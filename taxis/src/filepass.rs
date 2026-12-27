//! The checker's pass over a share's file as it is written (`file`): one read of its bytes from first to last, for the
//! file's hash, its two sums under the weights, the few elements a check reads besides, and the test that every point
//! is in its group (the groups are tested together, below).
//!
//!
//! A file is some 29 GiB, and nothing of it is kept but the quotient powers and two cubes of bases (a few hundred
//! megabytes at a lock's real sizes). The weights of a check come from the file's hash, so the hash is given first, by
//! the maker with its claim, and the pass holds the bytes it read to it at the end: one read, not two.
//!
//! The group test. `file::read` takes any point of the curve, and an opener may: a file that passed its checkers has
//! none off its group. A checker may not. A point off its group has a part in the cofactor's group, and the curve's
//! pairing on such a point in G2 is not the pairing: the file would pass the sums (with a chance a maker can wait
//! for: the part's order may be as small as 13, and one weight in 13 hides it) and not open. The curve's own test is a
//! scalar multiplication a point, and with it the pass costs half as much again. So the points are tested together
//! (`Together`): each goes into a number of sums under small coefficients the checker draws for itself, and each sum is
//! then tested alone. A part off the group has an order no smaller than the cofactor's smallest prime (3 for G1, 13
//! for G2), so for a coefficient drawn below that prime, whatever the other points are, at most one value of it lets
//! the sum come out in the group: a sum hides a point off its group with chance at most one in the prime, and all the
//! sums (41 for G1, 18 for G2) with chance below 2^-64. Each sum is tested by the group's definition (`in_group`). The coins are the checker's own, drawn as it reads: a maker
//! cannot make a file to fit them, and has one try a file.
use crate::ext::Ext;
use crate::file::{read_header, Header};
use crate::filecheck::*;
use crate::forms::Forms;
use crate::grid::{Coins, Grid, I};
use crate::opening::Qap;
use crate::pairing::{Bls12, G1, G2, GT};
use ark_bls12_381::{Bls12_381, Fr};
use ark_ec::{pairing::PairingOutput, short_weierstrass::Projective, CurveGroup, VariableBaseMSM};
use ark_ff::{BitIteratorBE, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

// the two curves' points by their own names (`ark_bls12_381::G1Projective` and `G2Projective`, which the compiler does
// not tell apart where a trait is implemented for both)
type G1Projective = Projective<ark_bls12_381::g1::Config>;
type G2Projective = Projective<ark_bls12_381::g2::Config>;

/// points a thread takes at a time: long enough for a sum to cost a point what a long sum does
const PART: usize = 1 << 16;

fn bad(why: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, why.to_string()) }

/// Whether a point of the curve is in its group, by the group's definition: r times it is the identity. The product is
/// made by doubling and adding alone, which is right for every point of the curve. The library's own multiplication is
/// not (of a G1 point it takes the scalar modulo r and splits it by the curve's endomorphism: both are right for
/// points of the group only), and its faster test rests on that multiplication. A pass tests one point a sum of the
/// test together, some sixty a file, so the plain way costs nothing.
pub fn in_group<G: CurveGroup>(p: &G) -> bool {
    let mut acc = G::zero();
    for bit in BitIteratorBE::without_leading_zeros(<G::ScalarField as PrimeField>::MODULUS) {
        acc.double_in_place();
        if bit { acc += *p; }
    }
    acc.is_zero()
}

/// a group of the file: its points' bytes, and its test together (the cofactor's smallest prime and the number of
/// sums: 3^-41 and 13^-18 are below 2^-64)
pub trait Side: CurveGroup<ScalarField = Fr> + VariableBaseMSM<MulBase = <Self as CurveGroup>::Affine> {
    const SIZE: usize;
    const TEST: (u32, usize);
}
impl Side for G1Projective {
    const SIZE: usize = 48;
    const TEST: (u32, usize) = (3, 41);
}
impl Side for G2Projective {
    const SIZE: usize = 96;
    const TEST: (u32, usize) = (13, 18);
}

/// The test of many points' group together: `TEST.1` sums, each of every point under a coefficient below `TEST.0`
/// drawn for it. A sum is kept as one bucket a coefficient.
pub struct Together<G: Side> { buckets: Vec<G> }
impl<G: Side> Together<G> {
    pub fn new() -> Self { Together { buckets: vec![G::zero(); G::TEST.1 * (G::TEST.0 as usize - 1)] } }
    /// every point into each sum
    pub fn take(&mut self, points: &[G::Affine], coins: &mut impl RngCore) {
        let width = G::TEST.0 as usize - 1;
        for p in points {
            for sum in self.buckets.chunks_mut(width) {
                let c = coins.gen_range(0..G::TEST.0) as usize;
                if c != 0 { sum[c - 1] += *p; }
            }
        }
    }
    pub fn merge(&mut self, o: &Self) { for (a, b) in self.buckets.iter_mut().zip(&o.buckets) { *a += *b; } }
    /// whether every sum is in the group: sum_c c bucket_c, by running sums from the top bucket down
    pub fn holds(&self) -> bool {
        self.buckets.chunks(G::TEST.0 as usize - 1).all(|sum| {
            let (mut run, mut all) = (G::zero(), G::zero());
            for b in sum.iter().rev() { run += *b; all += run; }
            in_group(&all)
        })
    }
}
impl<G: Side> Default for Together<G> { fn default() -> Self { Self::new() } }

/// a reader that hashes what is read through it
struct Hashing<R> { inner: R, hash: Sha256 }
impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

/// a length word, which the sizes fix
fn len(r: &mut impl Read, want: usize) -> io::Result<()> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    if u64::from_le_bytes(b) != want as u64 { return Err(bad("a list is not the length the sizes give it")); }
    Ok(())
}

/// What the pass does with a run of points: reads each off its bytes (any point of the curve), takes it into the test
/// together, and sums the run under its weights `k`. One thread a part; the points are given back.
fn weigh<G: Side>(bytes: &[u8], k: &[Fr], test: &mut Together<G>, coins: &mut impl RngCore) -> io::Result<(G, Vec<G::Affine>)> {
    assert_eq!(bytes.len(), k.len() * G::SIZE);
    if k.is_empty() { return Ok((G::zero(), vec![])); }
    let threads = std::thread::available_parallelism().map_or(1, |t| t.get());
    let per = k.len().div_ceil(threads);
    let parts: Vec<(&[u8], &[Fr], [u8; 32])> = bytes.chunks(per * G::SIZE).zip(k.chunks(per)).map(|(b, k)| (b, k, coins.gen())).collect();
    let done: Vec<Option<(G, Together<G>, Vec<G::Affine>)>> = std::thread::scope(|s| {
        let hs: Vec<_> = parts.into_iter().map(|(b, k, seed)| s.spawn(move || {
            let points = b.chunks(G::SIZE).map(|c| G::Affine::deserialize_with_mode(c, Compress::Yes, Validate::No).ok()).collect::<Option<Vec<G::Affine>>>()?;
            let mut t = Together::<G>::new();
            t.take(&points, &mut StdRng::from_seed(seed));
            Some((G::msm(&points, k).ok()?, t, points))
        })).collect();
        hs.into_iter().map(|h| h.join().expect("a part's thread")).collect()
    });
    let (mut sum, mut all) = (G::zero(), Vec::with_capacity(k.len()));
    for part in done {
        let (s, t, points) = part.ok_or_else(|| bad("not a point of the curve"))?;
        sum += s; test.merge(&t); all.extend(points);
    }
    Ok((sum, all))
}

/// a list of `k.len()` points, under the weights `k`: its sum, and its points when they are to be kept
fn list<G: Side>(r: &mut impl Read, k: &[Fr], keep: bool, test: &mut Together<G>, coins: &mut impl RngCore) -> io::Result<(G, Vec<G::Affine>)> {
    len(r, k.len())?;
    let step = std::thread::available_parallelism().map_or(1, |t| t.get()) * PART;
    let (mut sum, mut kept, mut buf) = (G::zero(), vec![], vec![]);
    for k in k.chunks(step) {
        buf.resize(k.len() * G::SIZE, 0);
        r.read_exact(&mut buf)?;
        let (s, points) = weigh::<G>(&buf, k, test, coins)?;
        sum += s;
        if keep { kept.extend(points); }
    }
    Ok((sum, kept))
}

/// a cube of bases: K1 rows of a cell a leg, a cell a list of `chunk.len()` points; the point j of the cell (k1, l) has
/// rho[k1] lam[l] chunk[j]. Its sum, and the points of the check's cell.
fn cube(r: &mut impl Read, d: &Dims<Fr>, w: &Weights<Fr>, chunk: &[Fr], test: &mut Together<G2Projective>, coins: &mut impl RngCore) -> io::Result<(G2Projective, Vec<G2>)> {
    let size = <G2Projective as Side>::SIZE;
    let (mut bytes, mut k) = (Vec::new(), Vec::new());
    len(r, d.k1)?;
    for rho in &w.rho {
        len(r, w.lam.len())?;
        for lam in &w.lam {
            len(r, chunk.len())?;
            let at = bytes.len();
            bytes.resize(at + chunk.len() * size, 0);
            r.read_exact(&mut bytes[at..])?;
            k.extend(chunk.iter().map(|c| *rho * lam * c));
        }
    }
    let (sum, points) = weigh::<G2Projective>(&bytes, &k, test, coins)?;
    let at = (CELL.0 * w.lam.len() + CELL.1) * chunk.len();
    Ok((sum, points[at..at + chunk.len()].iter().map(|a| G2((*a).into())).collect()))
}

/// What a pass takes from a file's bytes: `combination`'s two sums and the y column's, the few elements the public
/// values and the equations read, the hash of the bytes, and whether every point is in its group.
pub struct Taken {
    /// SHA-256 of the file's bytes
    pub hash: [u8; 32],
    pub t1: G1,
    pub t2: G2,
    pub y: G1,
    /// the quotient powers, the cell's quotient bases and its first remainder base
    pub quo: Vec<G1>,
    pub cell_quo: Vec<G2>,
    pub cell_rem: G2,
    pub akappa: GT,
    pub masked: [u8; 32],
    /// every point of the file is in its group, by the test together (the copy of the key by its own, as it is read)
    pub in_group: bool,
}

/// One read of a file: the header is the lock's, every list has the length the sizes give it, every point is a point
/// of its curve, and nothing follows the last element; an error of the kind `InvalidData` otherwise (or of the
/// reader's own, such as a file that ends early).
pub fn pass(r: &mut impl Read, header: &Header, d: &Dims<Fr>, w: &Weights<Fr>, coins: &mut impl RngCore) -> io::Result<Taken> {
    let mut r = Hashing { inner: r, hash: Sha256::new() };
    if read_header(&mut r)? != *header { return Err(bad("not the lock's header")); }
    let n1 = d.unknowns + 1;
    let sigma = geometric(w.sigma, n1);
    let (mut test1, mut test2) = (Together::<G1Projective>::new(), Together::<G2Projective>::new());

    // G1: the f rows (a row is its pairs' first elements, then their second), the quotient and remainder powers, y
    len(&mut r, d.k1)?;
    let mut f = G1Projective::zero();
    for rho in &w.rho { for chi in w.chi { f += list::<G1Projective>(&mut r, &sigma, false, &mut test1, coins)?.0 * (*rho * chi); } }
    let (quo_sum, quo) = list::<G1Projective>(&mut r, &geometric(w.quo, d.dq), true, &mut test1, coins)?;
    let keys: Vec<usize> = d.rem().collect();
    len(&mut r, keys.len())?;
    for k in &keys { len(&mut r, *k)?; }
    let powers = geometric(w.rem, d.dr);
    let rem = list::<G1Projective>(&mut r, &keys.iter().map(|k| powers[*k]).collect::<Vec<Fr>>(), false, &mut test1, coins)?.0;
    let y = list::<G1Projective>(&mut r, &sigma, false, &mut test1, coins)?.0;
    let t1 = f * w.class[0] + quo_sum * w.class[1] + rem * w.class[2] + y * w.class[3];

    // G2: the legs and their alpha-copies, the leg factors, the four cubes, the tie lists
    let legs = |r: &mut Hashing<_>, test: &mut Together<G2Projective>, coins: &mut _| -> io::Result<G2Projective> {
        len(r, w.lam.len())?;
        let mut hs = G2Projective::zero();
        for lam in &w.lam { for psi in w.psi { hs += list::<G2Projective>(r, &sigma, false, test, coins)?.0 * (*lam * psi); } }
        Ok(hs)
    };
    let (h, ah) = (legs(&mut r, &mut test2, coins)?, legs(&mut r, &mut test2, coins)?);
    let s = list::<G2Projective>(&mut r, &w.lam, false, &mut test2, coins)?.0;
    let as_ = list::<G2Projective>(&mut r, &w.lam, false, &mut test2, coins)?.0;
    let (bquo, cell_quo) = cube(&mut r, d, w, &w.cq, &mut test2, coins)?;
    let abquo = cube(&mut r, d, w, &w.cq, &mut test2, coins)?.0;
    let (brem, cell_rem) = cube(&mut r, d, w, &w.cr, &mut test2, coins)?;
    let abrem = cube(&mut r, d, w, &w.cr, &mut test2, coins)?.0;
    let te = geometric(w.te, 2 * d.n - 1);
    let ties = |r: &mut Hashing<_>, test: &mut Together<G2Projective>, coins: &mut _| -> io::Result<G2Projective> {
        len(r, I.len())?;
        let mut t = G2Projective::zero();
        for ((a, iota), tie) in I.iter().zip(&w.tie) {
            len(r, *a)?;
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            if b[0] != *iota as u8 { return Err(bad("a tie list is not the one the sizes give")); }
            t += list::<G2Projective>(r, &te[..tie_len(d.n, *iota)], false, test, coins)?.0 * tie;
        }
        Ok(t)
    };
    let (btie, abtie) = (ties(&mut r, &mut test2, coins)?, ties(&mut r, &mut test2, coins)?);
    let side = |hs: G2Projective, s: G2Projective, bq: G2Projective, br: G2Projective, tie: G2Projective| {
        hs * w.class[4] + s * w.class[5] + bq * w.class[6] + br * w.class[7] + tie * w.class[8]
    };
    let t2 = side(h, s, bquo, brem, btie) + side(ah, as_, abquo, abrem, abtie) * w.nu;

    // the copy of the key, held to its group as it is read; the masked scalar; and no byte after
    let akappa = PairingOutput::<Bls12_381>::deserialize_compressed(&mut r).map_err(|_| bad("not an element of the target group"))?;
    let mut masked = [0u8; 32];
    r.read_exact(&mut masked)?;
    if r.inner.read(&mut [0u8; 1])? != 0 { return Err(bad("bytes after the file's last element")); }
    Ok(Taken {
        hash: r.hash.finalize().into(), t1: G1(t1), t2: G2(t2), y: G1(y),
        quo: quo.into_iter().map(|a| G1(a.into())).collect(), cell_quo, cell_rem: *cell_rem.first().ok_or_else(|| bad("no remainder chunk"))?,
        akappa: GT(akappa), masked, in_group: test1.holds() && test2.holds(),
    })
}

/// `filecheck::check` for a file as it is written: `file` is the hash the maker gave for it (the weights come from
/// it), `header` the lock's, and `coins` the checker's own randomness for the group test. `Ok(false)` for a file that
/// is not the header's, the sizes', the hash's, the curve's or the groups', or whose claim does not hold; an error only
/// where the reading itself failed. Nothing here holds the claim to a proof: a checker comes in through
/// `checked::check_share`, which takes the public values of the proof it verified and refuses a claim that is not theirs.
#[allow(clippy::too_many_arguments)]
pub fn check_file(
    q: &Qap<Fr>, ext: &Ext<Fr>, grid: &Grid, phi: &(impl Forms<Fr> + ?Sized), header: &Header,
    context: &[u8], beacon: &[u8; 32], rseed: &[u8; 32], file: &[u8; 32], bytes: &mut impl Read, point: &[u8; 33],
    claim: &Claim<Fr, Bls12>, coins: &mut impl RngCore,
) -> io::Result<bool> {
    let d = dims_of(q, ext, grid, header.g);
    if (header.unknowns, header.n, header.k1, header.k2, header.jq, header.jr) != (d.unknowns, d.n, d.k1, d.k2, d.jq, d.jr) { return Ok(false); }
    let ctx = context_of(context);
    let base = claim_base(&d, &ctx, file, beacon, rseed, &claim.secret);
    let seed = weights_seed::<Fr, Bls12>(&base, &claim.blinds);
    let w = Weights::derive(&seed, &d);
    let t = match pass(bytes, header, &d, &w, coins) {
        Ok(t) => t,
        Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof) => return Ok(false),
        Err(e) => return Err(e),
    };
    if t.hash != *file || !t.in_group { return Ok(false); }
    let Some(pv) = public_of::<Fr, Bls12>(q, phi, &d, &w, t.y, &t.quo, &t.cell_quo, t.cell_rem) else { return Ok(false) };
    Ok(holds(&d, &ctx, &base, &seed, beacon, rseed, point, &pv, t.t1, t.t2, t.akappa, &t.masked, claim))
}

/// The maker's side for a file as it is written: the claim from its coins (`filecheck::claim_for`), given out only once
/// the file's bytes have passed the checker's own pass with it. `file` is the hash the maker made as it wrote the file
/// and `masked` the file's masked scalar. `Ok(None)` when the coins are not the secret's and the beacon's, the
/// statement does not hold, or the file as written does not pass: nothing is given out then. The pass is a checker's, at
/// a checker's cost; it also finds what a fault of the maker's machine did to the file before another seat does.
#[allow(clippy::too_many_arguments)]
pub fn claim_file(
    q: &Qap<Fr>, ext: &Ext<Fr>, grid: &Grid, phi: &(impl Forms<Fr> + ?Sized), header: &Header,
    context: &[u8], beacon: &[u8; 32], file: &[u8; 32], masked: &[u8; 32], bytes: &mut impl Read, point: &[u8; 33],
    coins: &Coins<Fr>, s: &Secret<Fr>, rng: &mut impl RngCore,
) -> io::Result<Option<Claim<Fr, Bls12>>> {
    let Some(claim) = claim_for::<Fr, Bls12>(q, ext, grid, phi, header.g, context, beacon, file, masked, point, coins, s) else { return Ok(None) };
    Ok(check_file(q, ext, grid, phi, header, context, beacon, &commit_r(&s.rseed), file, bytes, point, &claim, rng)?.then_some(claim))
}
