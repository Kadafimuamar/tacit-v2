//! Whether a share's file is what `grid::encrypt` makes. One independent review looked for
//! a file that passes and is not the encryption and for what a claim gives away; its attacks and its privacy cases are
//! the tests `filecheck_attacks` and `filecheck_privacy`. The proof this needs has its program (`filecheck-guest`), a
//! tool that proves it (`filecheck-prove`) and a checker's command that verifies it (`taxis check-share`,
//! `checked::vouch`). The program has a pinned build (`repro/taxis-guests.sh`: the two source trees
//! and the ELF's sha256) and a key, the one the draw's `CHECK_VKEY` is deployed with (`sol/script/DeployTaxisSeatGate.s.sol`).
//!
//! A lock whose key is the sum of its makers' shares is stolen only if every maker kept its share, but it is stuck if any
//! one file does not open, and nothing in the lock's own equations shows that a file opens before a witness exists. This
//! module is the check that closes that: a file passes only if it is, element for element, the encryption under some coins
//! of the scalar of the share's point, with the coins as `sample` gives them. Such a file opens to that scalar for every
//! witness (the scheme's completeness), and one that is not such a file does not pass.
//!
//! How, without the checker seeing a coin. Every element of the file is the encoding of a polynomial in the coins. Take
//! random weights, one a row, a leg, a class and so on, and powers of one random value along each long list (the unknowns,
//! the quotient and remainder powers, the tie exponents), with an element's weight the product of the ones of its place:
//! the sum of the file's G1 elements under these weights is one point, T1, and likewise T2 in G2 (`combination`: one pass
//! over the file, a multi-scalar multiplication). The same sums of the exponents, t1 and t2, are a short computation from
//! the coins, because the weights factor the way the file does (`sums`). If the file differs from the encryption in any
//! element, T1 - [t1] or T2 - [t2] is a nonzero polynomial in weights the maker did not know when it fixed the file and
//! the coins: of degree one in each 128-bit weight (at most three of them in a term in G1, five in G2) and at most the
//! list's length in each power's base (a whole field element), so the two agree with chance about 5 / 2^128.
//!
//! The maker proves `statement` in zero knowledge, and this crate builds no such proof: here `statement` is called in
//! the clear by the tests, in the proof's place. The tool `filecheck-prove` makes it, and the one kind it writes is the
//! one kind a checker takes (`checked::check_proof`): SP1's proof of the program wrapped in a Groth16 proof on
//! BLS12-381, under the ceremony's sealed key (`sp1::SEALED_VK_SHA256`). That proof is zero-knowledge: its prover
//! (gnark) blinds A and B with two fresh scalars, so A and B are uniform whatever the witness and C is what the
//! verifier's equation leaves, and a reader learns the five public inputs and nothing else. The SP1 proofs under it
//! (core, compressed, shrink, wrap) are not zero-knowledge: SP1 6.2.4 masks nothing, a core proof carries evaluations
//! of the run's trace, the coins in it, and each proof above carries evaluations of the trace of a verifier of the one
//! below. They are the Groth16 proof's witness, never given out: they stay with the job on the maker's machine and go
//! with it. What is proved is one program, `run(job, bls::key)` (the
//! crate `filecheck-guest`): it fixes the function from kappa to the masked scalar's pad, and it makes the digest of its
//! public values itself, of the very values the statement ran on. A checker verifies a proof against that program's
//! verification key and holds what it makes public, every byte, to its own side (`public_values`): the digest of the
//! public values it derived from the file (`inputs`), then the commitment to the five sums and the three sums its
//! equations are given (`checked::Checked::proved`, `checked::check_share`). A proof of `statement` with the key
//! function left to the maker, or one that did not bind every public value, would show nothing; and so would a proof
//! held to the digest alone, for the sums the equations are given would then be the maker's to choose. The proof has to be an
//! argument of knowledge (the argument below is about the coins the maker committed to) and zero-knowledge. The
//! statement works in the field alone, on the coins: no group element goes into it and none comes out but the key's
//! (below). It is small, because the file vouches for its own large
//! sums. The five values of the coins that would cost a pass over the unknowns or the points are handed to the statement
//! by the maker (`Aux`), and each is pinned to the file, through values a checker reads off it (`Public`):
//! - ys = sum_i sigma^i y_i, pinned by [zeta'' ys]_1 = sum_i sigma^i ycol_i. So the masks y are the y column's, and
//!   need no commitment of their own;
//! - Z(tau) and Z0(tau), pinned by one cell of the quotient bases and one of the remainder bases (in G2);
//! - A_sigma(tau) and B_sigma(tau), the columns' polynomials summed under sigma: the checker interpolates A_sigma (it is
//!   public), sums the file's quotient powers under its coefficients a chunk at a time and pairs each chunk with the
//!   same cell's chunk base: on an encryption that is [gamma Z(tau) A_sigma(tau)]_T;
//! - the same pass-through of L_rho + mix Z0 holds Z(tau) and Z0(tau) to the tau of the quotient powers;
//! - and the file's copy [alpha kappa]_T is a pin of the same kind, on the key.
//! Each pin fixes its value as a function of the file, the committed coins and the weights that is linear in sigma's
//! powers, with coefficients set before the weights: so the argument above runs with those coefficients in the place of
//! y, A(tau), B(tau), Z(tau) and Z0(tau), and gives that every element is the encryption's formula over them. Among the
//! elements are the quotient powers and the cell's bases, and once those are the formula's the pass-throughs say the
//! coefficients are A_i(tau), B_i(tau), Z(tau) and Z0(tau) themselves. (A value handed over with no pin would be a free
//! unknown in one linear equation: the maker could then make any file pass.)
//!
//! The pins are equations between group elements, and the statement does not test them: the checker does, folded into the
//! two sums and a third in GT. The statement commits to the five sums it was handed (`commit_aux`), and a second round of
//! weights comes from that commitment (`Fold`): the statement gives out
//! - u1 = t1 + mu_y zeta'' ys,
//! - u2 = t2 + gamma (mu_pz Z(tau) / zeta + mu_p0 Z0(tau) / zeta'),
//! - uT = gamma Z(tau) (mu_a as + mu_b bs + mu_l (L_rho(tau) + mix Z0(tau))) + mu_k alpha kappa,
//! each plus a blind, and the checker tests T1 + mu_y Y = [u1]_1, T2 + mu_pz Pz + mu_p0 P0 = [u2]_2 and
//! mu_a Ga + mu_b Gb + mu_l Gl + mu_k [alpha kappa]_T = [uT]_T (with the blinds' elements on the left). The five sums
//! were fixed before the fold weights, so each pin holds or its own weight shows it, with chance 2^-128 a pin.
//!
//! What else the statement takes in and gives out:
//! - the weights come from a hash of the file, the maker's commitments and a public beacon (`weights_seed`), so the file
//!   and the coins are fixed before them;
//! - u1, u2 and uT would each tell a reader one fact about the coins, so each has a blind, and the maker publishes
//!   [b1]_1, [b2]_2 and [bT]_T beside the file. The sums a checker sees are uniform, and the three elements are then no
//!   more than the file already gives. A blind used under two sets of weights would give the difference of two sums
//!   away, so the blinds are not drawn: they are a function of a key committed with the coins and of everything else
//!   the claim fixes (`blinds`, `claim_base`: the sizes, the context, the file, the beacon, the commitments), the same
//!   for the same claim and unrelated for any other. The statement does not test that the published elements are the
//!   blinds': they are fixed before the weights, and an element that is not its blind's leaves a constant in an
//!   equation whose every other term carries a weight;
//! - that holds for a claim whose sums are the file's. A claim about a file that was never made (the coins' under
//!   another beacon or context, or under other forms or another system than the file's) gives out a sum of that file,
//!   less its blind: a value in no file, and under two sets of forms one set of blinds twice. So a maker gives a claim
//!   out only for a file that passes the checker's own check with it: `claim` and `filepass::claim_file` test that,
//!   and that the coins are the secret's and the stream's (`fits`), before they return one;
//! - the integers r must be spread as `centered_r` spreads them, or Dec's bounded search misses t for most witnesses,
//!   and a maker knows many of a witness's bits beforehand (those the public inputs fix). So r is not the maker's to
//!   pick: it commits to a seed, and r is a stream keyed by that seed, a beacon it did not know then and the claim's
//!   context (`beacon_r`). Secret while the seed is, and spread for the search whatever the seed; the context makes it
//!   one share's, so a seed used for two shares under one beacon gives them two streams. That the commitment came
//!   before the beacon is for whoever keeps it (a contract: the maker registers it before it is drawn): `check` takes
//!   it from there, not from the claim;
//! - the coins fit `sample`'s conditions: the nonzero ones, tau off the points (Z(tau) is not zero and tau is not rho),
//!   epsilon off the K1 values that zero a row. The masks y are free: Dec opens for any y, a zero psi included;
//! - the masked scalar is the file's, under the key [kappa]_T: the one group element the statement makes (one
//!   exponentiation in GT, hashed), and the scalar is the share's point's.
//! What is left in the statement is one hash a pair of r's, one multiplication an unknown, a few thousand more, that
//! exponentiation and the point: no pass over the points, the columns' polynomials or the forms.
//!
//! What `check` does not do. It does not show the file is kept somewhere a redeemer can get it. And it takes the
//! elements of a file in memory to be of their groups: a point with a part outside (of the cofactor's group) is hidden
//! from the sums whenever its weight is zero modulo the part's order, a chance that is not small (one in 13 in G2, and
//! a maker tries salts until it is), and a pairing of such a point is not the scheme's: the file passes and does not
//! open. `file::read` takes any point of the curve. The check of a file as written is `filepass::check_file`, which
//! holds every point to its group as it reads; a checker uses that one.
//!
//! What a maker keeps to itself is wiped where this code holds it (`Secret`, `Small`, `Aux`, the stream's key), as far
//! as a program reaches. A prover that runs the statement holds the whole run: what a maker destroys is the machine it
//! made its file and its proof on.
use crate::ext::Ext;
use crate::forms::Forms;
use crate::grid::{key_of, Ciphertext, Coins, Grid, I};
use crate::group::Encoding;
use crate::opening::{at_tau, Qap};
use crate::pairing::Bilinear;
use crate::system::sdot;
use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
/// the statement and what the two sides share: the sizes, the weights, the secret, the stream of r, the commitments
pub use taxis_filecheck_core::*;

/// the sizes and the four field elements a statement needs, from a lock's system, extension and grid
pub fn dims_of<F: PrimeField>(q: &Qap<F>, ext: &Ext<F>, grid: &Grid, g: u64) -> Dims<F> {
    let (dq, dr) = grid.deltas(q);
    assert_eq!(q.lrho.coeffs.len(), q.d(), "L_rho has degree D - 1");
    Dims {
        unknowns: q.n, n: ext.n, c0: ext.c0, omega: ext.omega, k1: grid.k1, k2: grid.k2, jq: grid.jq, jr: grid.jr,
        dq, dr, nu: q.nu, rho: q.rho, lead: *q.lrho.coeffs.last().expect("a polynomial of degree D - 1"), g,
    }
}

/// the coins a statement is about, of an encryption's coins
pub fn small_of<F: PrimeField>(c: &Coins<F>) -> Small<F> {
    Small { tau: c.tau, om12: c.om12, om22: c.om22, alpha: c.alpha, pi: c.pi, s: c.s, ups: c.ups, zeta: c.zeta, zeta1: c.zeta1, zeta2: c.zeta2, eta: c.eta, eps: c.eps }
}

/// Whether the file is for this range and every list of it has the length these sizes give it (and the remainder powers
/// and the tie lists their names). An element the lengths leave out is one the combination does not weigh.
pub fn shape<F: PrimeField, P: Bilinear<F>>(d: &Dims<F>, ct: &Ciphertext<F, P>) -> bool {
    let (n1, legs) = (d.unknowns + 1, 3 * d.k2);
    let rows = |h: &Vec<Vec<[P::G2; 2]>>| h.len() == legs && h.iter().all(|r| r.len() == n1);
    let cube = |b: &Vec<Vec<Vec<P::G2>>>, j: usize| b.len() == d.k1 && b.iter().all(|r| r.len() == legs && r.iter().all(|c| c.len() == j));
    let ties = |t: &Vec<(usize, i8, Vec<P::G2>)>| t.len() == I.len() && t.iter().zip(I).all(|((a, iota, b), (ia, ii))| *a == ia && *iota == ii && b.len() == tie_len(d.n, ii));
    ct.n == d.unknowns && ct.g == d.g
        && ct.quo.len() == d.dq && ct.rem.iter().map(|(k, _)| *k).eq(d.rem())
        && ct.f.len() == d.k1 && ct.f.iter().all(|r| r.len() == n1) && ct.ycol.len() == n1
        && rows(&ct.h) && rows(&ct.ah) && ct.s.len() == legs && ct.as_.len() == legs
        && cube(&ct.bquo, d.jq) && cube(&ct.abquo, d.jq) && cube(&ct.brem, d.jr) && cube(&ct.abrem, d.jr)
        && ties(&ct.btie) && ties(&ct.abtie)
}

/// the checker's pass over the file: T1, the sum of its G1 elements under the weights, T2, of its G2 elements, and the
/// y column's own sum under sigma's powers (it is in T1, and the statement is held to it)
pub struct Pass<F: PrimeField, P: Bilinear<F>> {
    pub t1: P::G1,
    pub t2: P::G2,
    pub y: P::G1,
}

/// `None` for a file that does not have its shape (`shape`).
pub fn combination<F: PrimeField, P: Bilinear<F>>(d: &Dims<F>, ct: &Ciphertext<F, P>, w: &Weights<F>) -> Option<Pass<F, P>> {
    if !shape(d, ct) { return None; }
    let sigma = geometric(w.sigma, d.unknowns + 1);
    // a row of pairs under the columns' weights: the two sums, then the pair's own weights
    let pairs1 = |row: &[[P::G1; 2]]| {
        let (a, b): (Vec<P::G1>, Vec<P::G1>) = row.iter().map(|e| (e[0], e[1])).unzip();
        P::G1::msm(&a, &sigma).mul(w.chi[0]).add(P::G1::msm(&b, &sigma).mul(w.chi[1]))
    };
    let pairs2 = |row: &[[P::G2; 2]]| {
        let (a, b): (Vec<P::G2>, Vec<P::G2>) = row.iter().map(|e| (e[0], e[1])).unzip();
        P::G2::msm(&a, &sigma).mul(w.psi[0]).add(P::G2::msm(&b, &sigma).mul(w.psi[1]))
    };
    let f = ct.f.iter().zip(&w.rho).fold(P::G1::zero(), |acc, (row, rho)| acc.add(pairs1(row).mul(*rho)));
    let rem: Vec<P::G1> = ct.rem.iter().map(|(_, e)| *e).collect();
    let powers = geometric(w.rem, d.dr);
    let rem_w: Vec<F> = ct.rem.iter().map(|(k, _)| powers[*k]).collect();
    let y = P::G1::msm(&ct.ycol, &sigma);
    let t1 = f.mul(w.class[0])
        .add(P::G1::msm(&ct.quo, &geometric(w.quo, d.dq)).mul(w.class[1]))
        .add(P::G1::msm(&rem, &rem_w).mul(w.class[2]))
        .add(y.mul(w.class[3]));
    // the cells' weights: rho[k1] lam[l] and the chunk's
    let cells = |b: &Vec<Vec<Vec<P::G2>>>, chunk: &[F]| {
        let (mut bases, mut k) = (vec![], vec![]);
        for (row, rho) in b.iter().zip(&w.rho) { for (cell, lam) in row.iter().zip(&w.lam) { for (e, c) in cell.iter().zip(chunk) {
            bases.push(*e); k.push(*rho * lam * c);
        } } }
        P::G2::msm(&bases, &k)
    };
    let te = geometric(w.te, 2 * d.n - 1);
    let side = |h: &Vec<Vec<[P::G2; 2]>>, s: &Vec<P::G2>, bquo: &Vec<Vec<Vec<P::G2>>>, brem: &Vec<Vec<Vec<P::G2>>>, btie: &Vec<(usize, i8, Vec<P::G2>)>| {
        let hs = h.iter().zip(&w.lam).fold(P::G2::zero(), |acc, (row, lam)| acc.add(pairs2(row).mul(*lam)));
        let tie = btie.iter().zip(&w.tie).fold(P::G2::zero(), |acc, ((_, _, bases), t)| acc.add(P::G2::msm(bases, &te[..bases.len()]).mul(*t)));
        hs.mul(w.class[4])
            .add(P::G2::msm(s, &w.lam).mul(w.class[5]))
            .add(cells(bquo, &w.cq).mul(w.class[6]))
            .add(cells(brem, &w.cr).mul(w.class[7]))
            .add(tie.mul(w.class[8]))
    };
    let t2 = side(&ct.h, &ct.s, &ct.bquo, &ct.brem, &ct.btie).add(side(&ct.ah, &ct.as_, &ct.abquo, &ct.abrem, &ct.abtie).mul(w.nu));
    Some(Pass { t1, t2, y })
}

/// What a checker reads off the file besides the two sums: the values the maker's handed-over sums are pinned to (in
/// the checker's three equations, under the fold weights), and the forms at sigma's powers, which the statement takes
/// in. None is a secret: each is a public function of the file and the weights.
pub struct Public<F: PrimeField, P: Bilinear<F>> {
    /// sum_i sigma^i ycol_i: [zeta'' ys]_1 on an encryption
    pub y: P::G1,
    /// the cell's first quotient base and first remainder base: [gamma Z(tau) / zeta]_2 and [gamma Z0(tau) / zeta']_2
    pub pz: P::G2,
    pub p0: P::G2,
    /// A_sigma, B_sigma and L_rho + mix Z0 through the quotient powers and the cell's bases: [gamma Z(tau) p(tau)]_T
    pub ga: P::GT,
    pub gb: P::GT,
    pub gl: P::GT,
    /// the forms at sigma's powers, phi_e(1, sigma, sigma^2, ...): the tie masks of a leg, summed under sigma, are
    /// three evaluations of the polynomial with these coefficients
    pub zs: Vec<F>,
}

/// sum_j e(sum_k p_{j dq + k} quo_k, cell_j): the polynomial p through the file's quotient powers `quo` and the cell's
/// quotient bases `cell`, as Dec passes a quotient through them. On an encryption it is [gamma Z(tau) p(tau)]_T. `None`
/// if p has more coefficients than the chunks hold, or the two lists are not the sizes' lengths.
fn through<F: PrimeField, P: Bilinear<F>>(d: &Dims<F>, quo: &[P::G1], cell: &[P::G2], p: &[F]) -> Option<P::GT> {
    if p.len() > d.jq * d.dq || quo.len() != d.dq || cell.len() != d.jq { return None; }
    let (a, b): (Vec<P::G1>, Vec<P::G2>) = (0..d.jq).map(|j| {
        let k: Vec<F> = (0..d.dq).map(|k| p.get(j * d.dq + k).copied().unwrap_or(F::zero())).collect();
        (P::G1::msm(quo, &k), cell[j])
    }).unzip();
    Some(P::multi_pair(&a, &b))
}

/// The checker's public values for a file that has its shape; `y` is `combination`'s. Its cost beside the pass is
/// small: two interpolations over the points, three sums over the quotient powers, 3 jq pairings and the forms once.
pub fn public<F: PrimeField, P: Bilinear<F>>(q: &Qap<F>, phi: &(impl Forms<F> + ?Sized), d: &Dims<F>, ct: &Ciphertext<F, P>, w: &Weights<F>, y: P::G1) -> Option<Public<F, P>> {
    if !shape(d, ct) { return None; }
    public_of(q, phi, d, w, y, &ct.quo, &ct.bquo[CELL.0][CELL.1], ct.brem[CELL.0][CELL.1][0])
}

/// `public` from the few elements it reads of a file: the quotient powers, the cell's quotient bases and its first
/// remainder base (a pass over a file's bytes keeps these and nothing else of it: `filepass`).
#[allow(clippy::too_many_arguments)]
pub fn public_of<F: PrimeField, P: Bilinear<F>>(
    q: &Qap<F>, phi: &(impl Forms<F> + ?Sized), d: &Dims<F>, w: &Weights<F>, y: P::G1, quo: &[P::G1], cell_quo: &[P::G2], cell_rem: P::G2,
) -> Option<Public<F, P>> {
    if q.d() > d.jq * d.dq { return None; }
    let sigma = geometric(w.sigma, d.unknowns + 1);
    // A_sigma = sum_i sigma^i A_i: its value at each point is the point's row against sigma's powers
    let col = |rows: &[Vec<(usize, F)>]| q.tree.interpolate(&rows.iter().map(|r| sdot(r, &sigma)).collect::<Vec<F>>());
    let (a, b) = (col(&q.a), col(&q.b));
    let mut rel = q.lrho.coeffs.clone();
    if rel.len() < q.z0.coeffs.len() { rel.resize(q.z0.coeffs.len(), F::zero()); }
    for (r, z) in rel.iter_mut().zip(&q.z0.coeffs) { *r += w.mix * z; }
    Some(Public {
        y, pz: *cell_quo.first()?, p0: cell_rem,
        ga: through::<F, P>(d, quo, cell_quo, &a.coeffs)?, gb: through::<F, P>(d, quo, cell_quo, &b.coeffs)?, gl: through::<F, P>(d, quo, cell_quo, &rel)?,
        zs: phi.apply(&sigma),
    })
}

/// the maker's five sums, from its coins; `None` when tau is one of the points
pub fn aux<F: PrimeField>(q: &Qap<F>, c: &Coins<F>, w: &Weights<F>) -> Option<Aux<F>> {
    let n1 = q.n + 1;
    if q.pts.contains(&c.tau) || c.y.len() != n1 { return None; }
    let sigma = geometric(w.sigma, n1);
    let dot = |a: &[F], b: &[F]| a.iter().zip(b).map(|(x, y)| *x * y).sum::<F>();
    let lag = q.tree.lagrange_at(c.tau);
    let (a_t, b_t) = (at_tau(&q.a, &lag, n1), at_tau(&q.b, &lag, n1));
    Some(Aux {
        ys: dot(&sigma, &c.y), as_: dot(&sigma, &a_t), bs: dot(&sigma, &b_t),
        zt: q.pts[..q.d() - 1].iter().map(|p| c.tau - p).product(), z0t: q.p0.iter().map(|p| c.tau - p).product(),
    })
}

/// a digest of every element of the file, in the file's order (a stand-in for the hash of the file as written)
pub fn digest<F: PrimeField, P: Bilinear<F>>(ct: &Ciphertext<F, P>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/file/v1"); h.update((ct.n as u64).to_le_bytes()); h.update(ct.g.to_le_bytes());
    let len = |h: &mut Sha256, n: usize| h.update((n as u64).to_le_bytes());
    len(&mut h, ct.f.len());
    for row in &ct.f { len(&mut h, row.len()); for e in row { h.update(e[0].bytes()); h.update(e[1].bytes()); } }
    for list in [&ct.quo, &ct.ycol] { len(&mut h, list.len()); for e in list.iter() { h.update(e.bytes()); } }
    len(&mut h, ct.rem.len());
    for (k, e) in &ct.rem { len(&mut h, *k); h.update(e.bytes()); }
    for rows in [&ct.h, &ct.ah] { len(&mut h, rows.len()); for row in rows.iter() { len(&mut h, row.len()); for e in row { h.update(e[0].bytes()); h.update(e[1].bytes()); } } }
    for list in [&ct.s, &ct.as_] { len(&mut h, list.len()); for e in list.iter() { h.update(e.bytes()); } }
    for cube in [&ct.bquo, &ct.abquo, &ct.brem, &ct.abrem] {
        len(&mut h, cube.len());
        for row in cube.iter() { len(&mut h, row.len()); for cell in row { len(&mut h, cell.len()); for e in cell { h.update(e.bytes()); } } }
    }
    for ties in [&ct.btie, &ct.abtie] {
        len(&mut h, ties.len());
        for (a, iota, bases) in ties.iter() { len(&mut h, *a); h.update(iota.to_le_bytes()); len(&mut h, bases.len()); for e in bases { h.update(e.bytes()); } }
    }
    h.update(ct.akappa.bytes()); h.update(ct.masked);
    h.finalize().into()
}

/// what a maker publishes with its file and its share
pub struct Claim<F: PrimeField, P: Bilinear<F>> {
    /// `commit_secret`
    pub secret: [u8; 32],
    /// [b1]_1, [b2]_2 and [bT]_T
    pub blinds: (P::G1, P::G2, P::GT),
    /// what the proof of `statement` gives out: its commitment to the five sums it was handed, and u1, u2 and uT, each
    /// plus its blind
    pub aux: [u8; 32],
    pub sums: [F; 3],
    /// The digest of the public values that proof is for (`inputs`). A proof binds its outputs to its inputs; nothing
    /// here does, so in the tests this field stands where the proof would. A checker holds a verified proof to all
    /// three of `inputs`, `aux` and `sums` (`public_values`): `checked::check_share` does.
    pub inputs: [u8; 32],
}

/// The seed of the weights: everything the maker fixed (`claim_base`), the blinds' elements among it.
pub fn weights_seed<F: PrimeField, P: Bilinear<F>>(base: &[u8; 32], blinds: &(P::G1, P::G2, P::GT)) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/seed/v4"); h.update(base);
    h.update(blinds.0.bytes()); h.update(blinds.1.bytes()); h.update(blinds.2.bytes());
    h.finalize().into()
}

/// A maker's side with the five sums of its choice and no test of its own: the claim for the file, once the beacon is
/// known. `sums_of` is given the weights and what a checker reads off the file. `None` as `statement`, or for a file
/// without its shape. This is what a maker that does not check itself would give out, and what the tests' cheating
/// makers use; a maker's own claim is `claim`'s.
#[allow(clippy::too_many_arguments)]
pub fn claim_with<F: PrimeField, P: Bilinear<F>>(
    q: &Qap<F>, ext: &Ext<F>, grid: &Grid, phi: &(impl Forms<F> + ?Sized), g: u64,
    context: &[u8], beacon: &[u8; 32], ct: &Ciphertext<F, P>, point: &[u8; 33], s: &Secret<F>,
    sums_of: impl FnOnce(&Weights<F>, &Public<F, P>) -> Option<Aux<F>>,
) -> Option<Claim<F, P>> {
    let d = dims_of(q, ext, grid, g);
    let ctx = context_of(context);
    let (rseed, secret) = (commit_r(&s.rseed), commit_secret(s));
    let base = claim_base(&d, &ctx, &digest(ct), beacon, &rseed, &secret);
    let [b1, b2, bt] = blinds::<F>(&s.blind, &base);
    let blinds = (P::G1::enc(b1), P::G2::enc(b2), P::GT::enc(bt));
    let seed = weights_seed::<F, P>(&base, &blinds);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, ct, &w)?;
    let pv = public(q, phi, &d, ct, &w, pass.y)?;
    let x = sums_of(&w, &pv)?;
    let out = statement(&d, &ctx, &base, &seed, beacon, &rseed, &secret, &ct.masked, point, &pv.zs, s, &x, |kappa| key_of::<F, P::GT>(&P::GT::enc(kappa)))?;
    Some(Claim { secret, blinds, aux: out.aux, sums: out.sums, inputs: inputs(&d, &ctx, &base, &seed, beacon, &rseed, &secret, &ct.masked, point, &pv.zs) })
}

/// Whether a maker's coins are the ones its secret, the beacon and the context give: the coins the statement is about
/// are the secret's, and the integers r are the stream's. A claim made of coins that are not would be about a file that
/// was never made, and what it gives out (a sum of that file's, less its blind) is in no file a reader holds.
pub fn fits<F: PrimeField>(d: &Dims<F>, context: &[u8], beacon: &[u8; 32], coins: &Coins<F>, s: &Secret<F>) -> bool {
    let Some(mut r) = beacon_r(&s.rseed, beacon, &context_of(context), d.g, d.unknowns) else { return false };
    let stream = r == coins.r;
    r.zeroize();
    stream && s.small.same(&small_of(coins))
}

/// The claim from the coins alone, for the file whose digest is `file` and whose masked scalar is `masked`: what
/// `claim` gives, with no pass over the file. A maker knows every exponent of its file, so the five sums are its
/// coins' and the forms at sigma's powers are the weights'; it hashes the file as it writes it. `None` as `statement`,
/// or when the coins are not the secret's and the beacon's (`fits`).
///
/// This does not see the file. A maker gives the claim out only once the file as written has passed the checker's own
/// pass with it (`filepass::claim_file` does both): a claim for a hash that is not these coins' file under these forms
/// is refused by every checker, and it gives a reader a value that is in no file.
#[allow(clippy::too_many_arguments)]
pub fn claim_for<F: PrimeField, P: Bilinear<F>>(
    q: &Qap<F>, ext: &Ext<F>, grid: &Grid, phi: &(impl Forms<F> + ?Sized), g: u64,
    context: &[u8], beacon: &[u8; 32], file: &[u8; 32], masked: &[u8; 32], point: &[u8; 33], coins: &Coins<F>, s: &Secret<F>,
) -> Option<Claim<F, P>> {
    let d = dims_of(q, ext, grid, g);
    if !fits(&d, context, beacon, coins, s) { return None; }
    let ctx = context_of(context);
    let (rseed, secret) = (commit_r(&s.rseed), commit_secret(s));
    let base = claim_base(&d, &ctx, file, beacon, &rseed, &secret);
    let [b1, b2, bt] = blinds::<F>(&s.blind, &base);
    let blinds = (P::G1::enc(b1), P::G2::enc(b2), P::GT::enc(bt));
    let seed = weights_seed::<F, P>(&base, &blinds);
    let w = Weights::derive(&seed, &d);
    let zs = phi.apply(&geometric(w.sigma, d.unknowns + 1));
    let x = aux(q, coins, &w)?;
    let out = statement(&d, &ctx, &base, &seed, beacon, &rseed, &secret, masked, point, &zs, s, &x, |kappa| key_of::<F, P::GT>(&P::GT::enc(kappa)))?;
    Some(Claim { secret, blinds, aux: out.aux, sums: out.sums, inputs: inputs(&d, &ctx, &base, &seed, beacon, &rseed, &secret, masked, point, &zs) })
}

/// The maker's side: its claim for the file it made with `coins`, whose r is `beacon_r` of the secret's seed. A maker
/// gives out only what a checker will take: `None` unless the coins are the secret's and the beacon's (`fits`) and the
/// claim passes `check` on this very file, under this beacon, context, system and forms. So no claim leaves a maker
/// for another beacon than its file's, for other forms or another system than its file's, or for a file that is not
/// its coins' encryption: each of those would give a reader a value that is in no file.
#[allow(clippy::too_many_arguments)]
pub fn claim<F: PrimeField, P: Bilinear<F>>(
    q: &Qap<F>, ext: &Ext<F>, grid: &Grid, phi: &(impl Forms<F> + ?Sized), g: u64,
    context: &[u8], beacon: &[u8; 32], ct: &Ciphertext<F, P>, point: &[u8; 33], coins: &Coins<F>, s: &Secret<F>,
) -> Option<Claim<F, P>> {
    if !fits(&dims_of(q, ext, grid, g), context, beacon, coins, s) { return None; }
    let c = claim_with(q, ext, grid, phi, g, context, beacon, ct, point, s, |w, _| aux(q, coins, w))?;
    check(q, ext, grid, phi, g, context, beacon, &commit_r(&s.rseed), ct, point, &c).then_some(c)
}

/// The checker's side, with no secret: the file has its shape and range, the claim's proof is for the public values this
/// file gives, and three equations hold between the file and what the proof gave out: the file's sum in G1 with the y
/// column's pin, its sum in G2 with the cell's two, and the three pass-throughs with the copy of the key in GT, each
/// under the fold weights and with its blind's element, are the encodings of the claim's three sums. `rseed` is the
/// maker's commitment to the seed of its r as it stood before the beacon (`commit_r`, from whoever kept it: not from
/// the claim). With the proof of `statement` (here: the claim's `inputs`), the file is the encryption of the point's
/// scalar.
///
/// This is the check on a file in memory, whose elements it takes to be of their groups. A file read from its bytes
/// is checked by `filepass::check_file`, which holds every point to its group as it reads: without that a point with a
/// part of small order passes the sums with a chance a maker can wait for, and the file does not open.
#[allow(clippy::too_many_arguments)]
pub fn check<F: PrimeField, P: Bilinear<F>>(
    q: &Qap<F>, ext: &Ext<F>, grid: &Grid, phi: &(impl Forms<F> + ?Sized), g: u64,
    context: &[u8], beacon: &[u8; 32], rseed: &[u8; 32], ct: &Ciphertext<F, P>, point: &[u8; 33], claim: &Claim<F, P>,
) -> bool {
    let d = dims_of(q, ext, grid, g);
    let ctx = context_of(context);
    let base = claim_base(&d, &ctx, &digest(ct), beacon, rseed, &claim.secret);
    let seed = weights_seed::<F, P>(&base, &claim.blinds);
    let w = Weights::derive(&seed, &d);
    let Some(pass) = combination(&d, ct, &w) else { return false };
    let Some(pv) = public(q, phi, &d, ct, &w, pass.y) else { return false };
    holds(&d, &ctx, &base, &seed, beacon, rseed, point, &pv, pass.t1, pass.t2, ct.akappa, &ct.masked, claim)
}

/// The end of a check, whatever read the file: the claim's proof is for the public values the file gives, and the
/// three equations hold between the file's two sums, its public values, its copy of the key and what the proof gave
/// out. (The blinds' elements are held to their groups by the equations: every other term is of its group, so a blind's
/// element with a part outside leaves the two sides unequal.) The claim's `inputs`, `aux` and `sums` are taken here as
/// what its proof made public: that they are, byte for byte, is for whoever verified the proof to see to
/// (`checked::check_share`). With an `aux` and sums of the maker's own choosing these equations hold for any file.
#[allow(clippy::too_many_arguments)]
pub fn holds<F: PrimeField, P: Bilinear<F>>(
    d: &Dims<F>, ctx: &[u8; 32], base: &[u8; 32], seed: &[u8; 32], beacon: &[u8; 32], rseed: &[u8; 32], point: &[u8; 33],
    pv: &Public<F, P>, t1: P::G1, t2: P::G2, akappa: P::GT, masked: &[u8; 32], claim: &Claim<F, P>,
) -> bool {
    let mu = Fold::<F>::derive(seed, &claim.aux);
    claim.inputs == inputs(d, ctx, base, seed, beacon, rseed, &claim.secret, masked, point, &pv.zs)
        && t1.add(pv.y.mul(mu.y)).add(claim.blinds.0) == P::G1::enc(claim.sums[0])
        && t2.add(pv.pz.mul(mu.pz)).add(pv.p0.mul(mu.p0)).add(claim.blinds.1) == P::G2::enc(claim.sums[1])
        && pv.ga.mul(mu.a).add(pv.gb.mul(mu.b)).add(pv.gl.mul(mu.l)).add(akappa.mul(mu.k)).add(claim.blinds.2) == P::GT::enc(claim.sums[2])
}

