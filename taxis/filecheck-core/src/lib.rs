//! The statement of the Taxis file check, and what it shares with the checker: the sizes, the weights, the secret, the
//! stream of r, the commitments. It is its own crate so that a proof's program can be made
//! of it: it works in the field alone, and sees neither the lock's system nor its file. What it is for, and why what it
//! gives out is enough, is in `tacit_taxis::filecheck`, which holds the checker's side.
use ark_ff::PrimeField;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub mod fast;

/// The kinds of a grid's legs and a leg's exponent of upsilon, as `grid::Grid::legs` has them (the checker's crate tests
/// that the two agree).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LegKind { E, O, V }
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Leg { pub kind: LegKind, pub exp: usize }
pub fn legs(k1: usize, k2: usize) -> Vec<Leg> {
    let mut v = vec![];
    for kind in [LegKind::E, LegKind::O, LegKind::V] { for j in 0..k2 {
        v.push(Leg { kind, exp: 2 * k1 * j + if kind == LegKind::O { 1 } else { 0 } });
    } }
    v
}

/// the index set of the tie lists, (a, iota), in the file's order (`grid::I`)
pub const TIES: [(usize, i8); 8] = [(1, 0), (1, 1), (2, -1), (2, 0), (2, 1), (3, -1), (3, 0), (3, 1)];

/// H_key of the bytes of [kappa]_T, as `grid::key_of` hashes them: the pad of the masked scalar
pub fn key_of_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(b"tacit-taxis/grid/key/v1"); h.update(bytes); h.finalize().into()
}

/// What a statement needs of a lock's system, extension and grid: sizes, and four field elements. A checker derives
/// them from the system (`tacit_taxis::filecheck::dims_of`); the statement is about them and never sees the system.
#[derive(Clone, Debug, PartialEq)]
pub struct Dims<F: PrimeField> {
    /// N: the file has N + 1 columns
    pub unknowns: usize,
    /// the extension: degree n, T^n - c0, omega
    pub n: usize,
    pub c0: F,
    pub omega: F,
    pub k1: usize,
    pub k2: usize,
    pub jq: usize,
    pub jr: usize,
    /// the chunk lengths: the file has the quotient powers k < dq, and the remainder powers k < dr that nu does not divide
    pub dq: usize,
    pub dr: usize,
    pub nu: usize,
    /// the key point, and 1 / Z(rho): L_rho = Z / Z(rho), with Z the monic polynomial of the other points
    pub rho: F,
    pub lead: F,
    pub g: u64,
}

impl<F: PrimeField> Dims<F> {
    /// the grid's legs, in the file's order
    pub fn legs(&self) -> Vec<Leg> { legs(self.k1, self.k2) }
    /// the remainder exponents of the file, in its order (`Qap::allowed` below dr)
    pub fn rem(&self) -> impl Iterator<Item = usize> + '_ { (0..self.dr).filter(move |k| k % self.nu != 0) }
    fn put(&self, h: &mut Sha256) {
        for x in [self.unknowns, self.n, self.k1, self.k2, self.jq, self.jr, self.dq, self.dr, self.nu] { h.update((x as u64).to_le_bytes()); }
        h.update(self.g.to_le_bytes());
        for x in [&self.c0, &self.omega, &self.rho, &self.lead] { put(h, x); }
    }
}

fn weight_hash(seed: &[u8; 32], list: u8, i: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/weight/v2"); h.update(seed); h.update([list]); h.update(i.to_le_bytes());
    h.finalize().into()
}
/// one weight: 128 bits of SHA-256 over the seed, the list and the place
fn weight<F: PrimeField>(seed: &[u8; 32], list: u8, i: u64) -> F {
    F::from(u128::from_le_bytes(weight_hash(seed, list, i)[..16].try_into().unwrap()))
}
/// the base of a list of powers: a whole field element (the 256 bits, reduced)
fn base<F: PrimeField>(seed: &[u8; 32], list: u8) -> F { F::from_le_bytes_mod_order(&weight_hash(seed, list, 0)) }

/// 1, x, x^2, ..., x^(len - 1)
pub fn geometric<F: PrimeField>(x: F, len: usize) -> Vec<F> {
    let mut p = F::one();
    (0..len).map(|_| { let v = p; p *= x; v }).collect()
}
/// sum_{e < len} x^e
fn geom<F: PrimeField>(x: F, len: usize) -> F {
    if x.is_one() { F::from(len as u64) } else { (x.pow([len as u64]) - F::one()) * (x - F::one()).inverse().expect("x is not one") }
}
/// sum_e w_e x^e
fn horner<F: PrimeField>(w: &[F], x: F) -> F { w.iter().rev().fold(F::zero(), |acc, c| acc * x + c) }

/// The weights of one check. An element's weight is the product of its class's and its places': f[k1][i][c] has
/// class[0] rho[k1] sigma^i chi[c]; h[l][j][c] has class[4] lam[l] sigma^j psi[c], and its alpha-copy nu times that.
pub struct Weights<F: PrimeField> {
    /// a left factor k1: the f rows, and the cells of bquo and brem
    pub rho: Vec<F>,
    /// a leg: h, ah, s, as_, and the cells of bquo and brem
    pub lam: Vec<F>,
    /// the two elements of an f pair
    pub chi: [F; 2],
    /// the two elements of an h pair
    pub psi: [F; 2],
    /// a quotient chunk, a remainder chunk
    pub cq: Vec<F>,
    pub cr: Vec<F>,
    /// a tie list (the order of `I`)
    pub tie: Vec<F>,
    /// f, quo, rem, ycol in G1; h, s, bquo, brem, btie in G2
    pub class: [F; 9],
    /// the alpha-copies against their originals
    pub nu: F,
    /// the bases of the lists of powers: unknown i has sigma^i (the columns of f, h and ah, and ycol), the quotient power
    /// k has quo^k, the remainder power k has rem^k, the tie exponent e has te^e
    pub sigma: F,
    pub quo: F,
    pub rem: F,
    pub te: F,
    /// Z0 beside L_rho in the polynomial that holds Z(tau) and Z0(tau) to the quotient powers
    pub mix: F,
}

impl<F: PrimeField> Weights<F> {
    pub fn derive(seed: &[u8; 32], d: &Dims<F>) -> Self {
        let v = |list: u8, len: usize| (0..len as u64).map(|i| weight::<F>(seed, list, i)).collect::<Vec<F>>();
        let two = |list: u8| [weight::<F>(seed, list, 0), weight::<F>(seed, list, 1)];
        let class: Vec<F> = v(11, 9);
        Weights {
            rho: v(0, d.k1), lam: v(2, 3 * d.k2), chi: two(3), psi: two(4), cq: v(7, d.jq), cr: v(8, d.jr), tie: v(9, TIES.len()),
            class: class.try_into().unwrap_or_else(|_| unreachable!()), nu: weight(seed, 12, 0),
            sigma: base(seed, 1), quo: base(seed, 5), rem: base(seed, 6), te: base(seed, 10), mix: weight(seed, 13, 0),
        }
    }
}

/// The second round of weights, 128 bits each, drawn once the maker's five sums are committed to (`commit_aux`): one a
/// pin, with which the checker's three equations carry the pins beside the two sums.
pub struct Fold<F: PrimeField> {
    /// the y column's sum, beside T1
    pub y: F,
    /// the cell's quotient base and remainder base, beside T2
    pub pz: F,
    pub p0: F,
    /// A_sigma, B_sigma and L_rho + mix Z0 through the quotient powers, and the copy of the key: in GT
    pub a: F,
    pub b: F,
    pub l: F,
    pub k: F,
}

impl<F: PrimeField> Fold<F> {
    pub fn derive(seed: &[u8; 32], aux: &[u8; 32]) -> Self {
        let one = |i: u8| {
            let mut h = Sha256::new();
            h.update(b"tacit-taxis/filecheck/fold/v1"); h.update(seed); h.update(aux); h.update([i]);
            let b: [u8; 32] = h.finalize().into();
            F::from(u128::from_le_bytes(b[..16].try_into().unwrap()))
        };
        Fold { y: one(0), pz: one(1), p0: one(2), a: one(3), b: one(4), l: one(5), k: one(6) }
    }
}

/// the length of tie list (a, iota)
pub fn tie_len(n: usize, iota: i8) -> usize { if iota == 0 { n - 1 } else { 2 * n - 1 } }

/// The cell (k1, leg) whose bases the pins and the pass-throughs use: any but the key cell (0, 0), whose quotient
/// base carries Z(tau)(tau - rho) in Z(tau)'s place.
pub const CELL: (usize, usize) = (0, 1);

/// The coins a statement is about: all of `grid::Coins` but the masks y (the file's y column holds them) and the
/// integers r (a stream of the maker's seed and the beacon).
#[derive(Clone)]
pub struct Small<F: PrimeField> {
    pub tau: F, pub om12: F, pub om22: F, pub alpha: F, pub pi: F, pub s: [F; 3], pub ups: F,
    pub zeta: F, pub zeta1: F, pub zeta2: F, pub eta: [F; 3], pub eps: F,
}
impl<F: PrimeField> Small<F> {
    /// the coins from `list`'s order
    pub fn from_list(l: [F; 16]) -> Self {
        Small { tau: l[0], om12: l[1], om22: l[2], alpha: l[3], pi: l[4], s: [l[5], l[6], l[7]], ups: l[8], zeta: l[9], zeta1: l[10], zeta2: l[11], eta: [l[12], l[13], l[14]], eps: l[15] }
    }
    fn list(&self) -> [F; 16] {
        [self.tau, self.om12, self.om22, self.alpha, self.pi, self.s[0], self.s[1], self.s[2], self.ups, self.zeta, self.zeta1, self.zeta2, self.eta[0], self.eta[1], self.eta[2], self.eps]
    }
    /// whether these are the same coins (a maker's test of its own values: not in constant time)
    pub fn same(&self, o: &Self) -> bool {
        let (mut a, mut b) = (self.list(), o.list());
        let same = a == b;
        a.iter_mut().chain(b.iter_mut()).for_each(|f| f.zeroize());
        same
    }
}
impl<F: PrimeField> Drop for Small<F> {
    fn drop(&mut self) {
        for f in [&mut self.tau, &mut self.om12, &mut self.om22, &mut self.alpha, &mut self.pi, &mut self.ups, &mut self.zeta, &mut self.zeta1, &mut self.zeta2, &mut self.eps] { f.zeroize(); }
        self.s.iter_mut().chain(self.eta.iter_mut()).for_each(|f| f.zeroize());
    }
}

/// what the statement is about, and a maker keeps to itself until its file is made and proved, then forgets
pub struct Secret<F: PrimeField> {
    pub small: Small<F>,
    /// the seed of its r (`beacon_r`), committed to before the beacon
    pub rseed: [u8; 32],
    pub salt: [u8; 32],
    /// the key of the blinds of the two sums (`blinds`)
    pub blind: [u8; 32],
    /// the share: a secp256k1 scalar, big-endian
    pub scalar: [u8; 32],
}
impl<F: PrimeField> Drop for Secret<F> {
    fn drop(&mut self) {
        self.rseed.zeroize(); self.salt.zeroize(); self.blind.zeroize(); self.scalar.zeroize();
    }
}

/// The five sums of the coins a maker hands its statement, each pinned to the file there: they cost a pass over the
/// unknowns or the points, which the maker makes outside the proof (`aux`). As secret as the coins: it does not print,
/// and it is wiped when dropped.
#[derive(Clone)]
pub struct Aux<F: PrimeField> {
    /// sum_i sigma^i y_i
    pub ys: F,
    /// sum_i sigma^i A_i(tau) and sum_i sigma^i B_i(tau)
    pub as_: F,
    pub bs: F,
    /// Z(tau), over the points but rho, and Z0(tau)
    pub zt: F,
    pub z0t: F,
}

impl<F: PrimeField> Aux<F> {
    /// whether these are the same five sums (a maker's test of its own values: not in constant time)
    pub fn same(&self, o: &Self) -> bool { self.ys == o.ys && self.as_ == o.as_ && self.bs == o.bs && self.zt == o.zt && self.z0t == o.z0t }
}
impl<F: PrimeField> Drop for Aux<F> {
    fn drop(&mut self) { for f in [&mut self.ys, &mut self.as_, &mut self.bs, &mut self.zt, &mut self.z0t] { f.zeroize(); } }
}

/// the row factors pi_k1 and the leg factors s_leg of the coins, as `encrypt` has them (wiped when dropped)
struct Factors<F: PrimeField> { pik: Vec<F>, sleg: Vec<F>, legs: Vec<Leg> }
impl<F: PrimeField> Drop for Factors<F> {
    fn drop(&mut self) { self.pik.iter_mut().chain(self.sleg.iter_mut()).for_each(|f| f.zeroize()); }
}

/// `None` when the coins do not fit `sample`'s conditions: a scalar Dec divides by or scales with is zero, or epsilon
/// zeroes a row
fn factors<F: PrimeField>(d: &Dims<F>, c: &Small<F>) -> Option<Factors<F>> {
    let nonzero = [c.om22, c.alpha, c.pi, c.s[0], c.s[1], c.s[2], c.ups, c.zeta, c.zeta1, c.zeta2, c.eta[0], c.eta[1], c.eta[2], c.eps];
    if nonzero.iter().any(|x| x.is_zero()) { return None; }
    let (om2, up2) = (d.omega.square(), c.ups.square());
    let (mut o, mut u) = (F::one(), F::one());
    let mut pik = Vec::with_capacity(d.k1);
    for _ in 0..d.k1 {
        let row = F::one() + c.eps * o;
        if row.is_zero() { return None; }
        pik.push(c.pi * u * row);
        o *= om2; u *= up2;
    }
    let legs = d.legs();
    let sx = |k: LegKind| match k { LegKind::E => c.s[0], LegKind::O => c.s[1], LegKind::V => c.s[2] };
    let sleg = legs.iter().map(|l| sx(l.kind) * c.ups.pow([l.exp as u64])).collect();
    Some(Factors { pik, sleg, legs })
}

/// gamma of the cell the pins use (`CELL`), `None` when the coins do not fit
pub fn cell_gamma<F: PrimeField>(d: &Dims<F>, c: &Small<F>) -> Option<F> {
    let k = factors(d, c)?;
    Some(k.pik[CELL.0] * k.sleg[CELL.1])
}

/// The two sums of the exponents `encrypt` gives the elements, (t1, t2) with T1 = [t1]_1 and T2 = [t2]_2 for the file
/// of these coins, whatever its plaintext (which is in no group element): from the coins, the five handed-over sums, the
/// forms at sigma (`Public::zs`) and rs = sum_i sigma^i r_i. Sums over rows, legs and chunks, three evaluations of the
/// forms' polynomial, and closed forms along the lists of powers. `None` when the coins do not fit.
pub fn sums<F: PrimeField>(d: &Dims<F>, w: &Weights<F>, zs: &[F], c: &Small<F>, x: &Aux<F>, rs: F) -> Option<(F, F)> {
    sums_of(d, w, zs, c, &factors(d, c)?, x, rs)
}

fn sums_of<F: PrimeField>(d: &Dims<F>, w: &Weights<F>, zs: &[F], c: &Small<F>, k: &Factors<F>, x: &Aux<F>, rs: F) -> Option<(F, F)> {
    let dot = |a: &[F], b: &[F]| a.iter().zip(b).map(|(x, y)| *x * y).sum::<F>();
    let om = d.omega;
    let (rows, legsum) = (dot(&w.rho, &k.pik), dot(&w.lam, &k.sleg));
    let (zm, zo, zp) = (horner(zs, -c.ups * om.inverse()?), horner(zs, -c.ups), horner(zs, -om * c.ups));
    let (einv, inv22) = (c.eps.inverse()?, c.om22.inverse()?);
    // G1: f, quo, rem, ycol
    let rem = { let xr = w.rem * c.tau; geom(xr, d.dr) - geom(xr.pow([d.nu as u64]), d.dr.div_ceil(d.nu)) };
    let t1 = w.class[0] * rows * (w.chi[0] * x.ys + w.chi[1] * (x.ys * c.om12 + x.as_ * c.om22))
        + w.class[1] * c.zeta * geom(w.quo * c.tau, d.dq)
        + w.class[2] * c.zeta1 * rem
        + w.class[3] * c.zeta2 * x.ys;
    // G2: h, s, bquo, brem, btie; the alpha-copies are alpha times these
    let h: F = k.legs.iter().zip(&k.sleg).zip(&w.lam).map(|((l, s), lam)| {
        let up = c.ups.pow([l.exp as u64]);
        let theta = match l.kind {
            LegKind::E | LegKind::O => up * (c.eta[0] * zo + c.eta[1] * zp) - einv * (-om * c.ups).pow([l.exp as u64]) * (c.eta[1] * zm + c.eta[2] * zo),
            LegKind::V => up * (c.eta[2] * zp - c.eta[0] * zm),
        };
        let (h0, h1) = (*s * (rs + x.as_) + theta, *s * (x.bs - x.ys));
        *lam * (w.psi[0] * (h0 - c.om12 * inv22 * h1) + w.psi[1] * h1 * inv22)
    }).sum();
    // every cell carries pik sleg Z(tau), and the key cell Z(tau)(tau - rho) in its place
    let cells = rows * legsum * x.zt + w.rho[0] * w.lam[0] * k.pik[0] * k.sleg[0] * x.zt * (c.tau - d.rho - F::one());
    let chunks = |cw: &[F], step: usize| horner(cw, c.tau.pow([step as u64]));
    let bquo = cells * c.zeta.inverse()? * chunks(&w.cq, d.dq);
    let brem = rows * legsum * x.z0t * c.zeta1.inverse()? * chunks(&w.cr, d.dr);
    let p_ups = c.ups.pow([d.n as u64]) - d.c0;
    let zi2 = c.zeta2.inverse()?;
    let tie: F = TIES.iter().zip(&w.tie).map(|((a, iota), t)| {
        let b = c.pi * c.eta[a - 1] * if *iota == 0 { p_ups } else if *iota == 1 { c.eps } else { einv } * zi2;
        *t * b * geom(w.te * c.ups, tie_len(d.n, *iota))
    }).sum();
    let plain = w.class[4] * h + w.class[5] * legsum + w.class[6] * bquo + w.class[7] * brem + w.class[8] * tie;
    Some((t1, (F::one() + w.nu * c.alpha) * plain))
}

/// A claim's context as the statement holds it: the digest of the bytes that name the lock, the maker and the share's
/// point (the header's bytes, the account, the point). It is in what a claim fixes before its blinds (`claim_base`), and
/// it keys the maker's stream of r beside its seed and the beacon: one seed under one beacon gives two shares two
/// streams.
pub fn context_of(context: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/context/v1"); h.update(context);
    h.finalize().into()
}

/// the key of a maker's stream of r: its seed, the beacon and the claim's context (`context_of`)
fn r_key(rseed: &[u8; 32], beacon: &[u8; 32], ctx: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/r-key/v3"); h.update(rseed); h.update(beacon); h.update(ctx);
    h.finalize().into()
}
/// block m of the stream: 40 bytes in, so one block of SHA-256, for two values. The block's number and a half's value
/// are big-endian, as SHA-256's own words are: a program that has the hash on words (`fast`) turns no byte over.
fn r_block(key: &[u8; 32], m: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(key); h.update(m.to_be_bytes());
    h.finalize().into()
}
/// One value of a block onto {2..g+1}: 2 + floor(v g / 2^128) for the half's 128 bits v. Two multiplications and no
/// division (the statement does this once an unknown); off uniform by less than g / 2^128.
fn r_of(block: &[u8; 32], half: usize, g: u64) -> u128 {
    let v = u128::from_be_bytes(block[16 * half..16 * half + 16].try_into().unwrap());
    let lo = (v as u64 as u128) * g as u128;
    let hi = ((v >> 64) as u128) * g as u128 + (lo >> 64);
    2 + (hi >> 64)
}
/// r_0 of the centered sampler, from r* and the sum of r_1..r_N
fn r_zero(n: usize, g: u64, star: u128, total: u128) -> u128 { (n as u128 * (g as u128 + 1)).div_ceil(2) + star - total / 2 }

/// The integers r_0..r_N of a maker, from its seed and a beacon it did not know when it committed to the seed, for the
/// share a context names (`context_of`): a stream of 128-bit values, two a SHA-256 block keyed by the three, each onto
/// {2..g+1} as `centered_r` draws them: value j, from half (j - 1) % 2 of block (j - 1) / 2, is r_j for j = 1..N, and
/// value N + 1 is r*; r_0 is `centered_r`'s. `None` when g is zero.
pub fn beacon_r(rseed: &[u8; 32], beacon: &[u8; 32], ctx: &[u8; 32], g: u64, n: usize) -> Option<Vec<u128>> {
    if g == 0 { return None; }
    let mut key = r_key(rseed, beacon, ctx);
    let mut out: Vec<u128> = Vec::with_capacity(n + 2);
    out.push(0);
    for m in 0..(n as u64 + 2) / 2 {
        let mut b = r_block(&key, m);
        for half in 0..2 { if out.len() < n + 2 { out.push(r_of(&b, half, g)); } }
        b.zeroize();
    }
    key.zeroize();
    let star = out.pop().expect("n + 1 values and r*");
    out[0] = r_zero(n, g, star, out[1..].iter().sum());
    Some(out)
}

/// sum_i sigma^i r_i over the r of `beacon_r`: the stream from its last block to its first, by Horner, with no list
/// kept. The statement's one pass: a hash a pair of unknowns and a multiplication an unknown. Inside SP1 it is `fast`'s
/// pass where that applies, which gives the same sum (`r_sum_in_limbs` is that pass anywhere).
pub fn r_sum<F: PrimeField>(rseed: &[u8; 32], beacon: &[u8; 32], ctx: &[u8; 32], g: u64, n: usize, sigma: F) -> Option<F> {
    if g == 0 { return None; }
    let mut key = r_key(rseed, beacon, ctx);
    #[cfg(all(target_os = "zkvm", target_vendor = "succinct"))]
    if fast::applies::<F>(g) { return Some(fast::r_sum(&key, g, n, sigma)); }
    let (mut acc, mut total, mut star) = (F::zero(), 0u128, 0u128);
    for m in (0..(n + 2) / 2).rev() {
        let mut b = r_block(&key, m as u64);
        for half in (0..2).rev() {
            let j = 2 * m + half + 1;
            if j > n + 1 { continue; }
            let r = r_of(&b, half, g);
            if j == n + 1 { star = r; } else { total += r; acc = acc * sigma + F::from(r); }
        }
        b.zeroize();
    }
    key.zeroize();
    let sum = acc * sigma + F::from(r_zero(n, g, star, total));
    acc.zeroize(); total.zeroize(); star.zeroize();
    Some(sum)
}

/// `r_sum` as a proof's program computes it (`fast`), wherever this runs; `None` where that pass does not apply
pub fn r_sum_in_limbs<F: PrimeField>(rseed: &[u8; 32], beacon: &[u8; 32], ctx: &[u8; 32], g: u64, n: usize, sigma: F) -> Option<F> {
    fast::applies::<F>(g).then(|| fast::r_sum(&r_key(rseed, beacon, ctx), g, n, sigma))
}

fn put<F: PrimeField>(h: &mut Sha256, x: &F) {
    let mut v = Vec::with_capacity(32);
    x.serialize_compressed(&mut v).expect("a vector takes every write");
    h.update(&v);
}

/// the maker's first commitment, to the seed of its r: sent before the beacon is known
pub fn commit_r(rseed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/rseed/v1"); h.update(rseed);
    h.finalize().into()
}

/// the maker's second commitment, to the rest of what the statement is about: the coins, the blinds' key and the
/// scalar. Sent with the file, so before the weights.
pub fn commit_secret<F: PrimeField>(s: &Secret<F>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/secret/v3"); h.update(s.salt); h.update(s.scalar); h.update(s.blind);
    for x in &s.small.list() { put(&mut h, x); }
    h.finalize().into()
}

/// What a claim fixes before its blinds: the sizes, the context (`context_of`), the file, the beacon and the maker's
/// two commitments. The context names the lock, the maker and the share's point (the header's bytes, the account, the
/// point), so a claim is for one share of one lock; the sizes are here so that one base is never a claim's under two
/// sets of them. (The forms and the system are not in it: a file as written holds its header, which names the forms,
/// under its hash, and a maker gives a claim out only once the file has passed its own check under them.)
pub fn claim_base<F: PrimeField>(d: &Dims<F>, ctx: &[u8; 32], file: &[u8; 32], beacon: &[u8; 32], rseed: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/base/v2");
    d.put(&mut h);
    h.update(ctx); h.update(file); h.update(beacon); h.update(rseed); h.update(secret);
    h.finalize().into()
}

/// The blinds of a claim's three sums: 512 bits of SHA-256 each, keyed by the secret's blind key, over what the claim
/// fixes (`claim_base`), reduced into the field. One claim has one set, whoever asks and however often; a claim that
/// differs in anything has a set unrelated to it.
pub fn blinds<F: PrimeField>(key: &[u8; 32], base: &[u8; 32]) -> [F; 3] {
    let one = |i: u8| {
        let mut bytes = [0u8; 64];
        for half in 0..2u8 {
            let mut h = Sha256::new();
            h.update(b"tacit-taxis/filecheck/blind/v1"); h.update(key); h.update(base); h.update([i, half]);
            bytes[32 * half as usize..32 * (half as usize + 1)].copy_from_slice(&h.finalize());
        }
        let b = F::from_le_bytes_mod_order(&bytes);
        bytes.zeroize();
        b
    };
    [one(0), one(1), one(2)]
}

/// The statement's commitment to the five sums it was handed, under the secret's salt: given out before the fold
/// weights, which come from it. It hides them as the salt hides the coins.
pub fn commit_aux<F: PrimeField>(salt: &[u8; 32], base: &[u8; 32], x: &Aux<F>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/aux/v1"); h.update(salt); h.update(base);
    for v in [&x.ys, &x.as_, &x.bs, &x.zt, &x.z0t] { put(&mut h, v); }
    h.finalize().into()
}

/// the digest of a statement's public values: the sizes, the context, what the claim fixes before its blinds, the seed
/// of the weights, the beacon, the two commitments, the file's masked scalar, the share's point, and the forms at
/// sigma's powers. No group element is among them.
#[allow(clippy::too_many_arguments)]
pub fn inputs<F: PrimeField>(
    d: &Dims<F>, ctx: &[u8; 32], base: &[u8; 32], seed: &[u8; 32], beacon: &[u8; 32], rseed: &[u8; 32], secret: &[u8; 32], masked: &[u8; 32], point: &[u8; 33], zs: &[F],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tacit-taxis/filecheck/inputs/v4");
    d.put(&mut h);
    h.update(ctx); h.update(base); h.update(seed); h.update(beacon); h.update(rseed); h.update(secret); h.update(masked); h.update(point);
    h.update((zs.len() as u64).to_le_bytes());
    for z in zs { put(&mut h, z); }
    h.finalize().into()
}

/// the compressed point of a secp256k1 scalar, `None` for zero or a value not below the group's order
pub fn point_of(scalar: &[u8; 32]) -> Option<[u8; 33]> {
    let key = k256::SecretKey::from_slice(scalar).ok()?;
    let mut point = [0u8; 33];
    point.copy_from_slice(key.public_key().to_encoded_point(true).as_bytes());
    Some(point)
}

/// what the statement gives out
#[derive(Clone, Debug, PartialEq)]
pub struct Stated<F: PrimeField> {
    /// its commitment to the five sums it was handed (`commit_aux`)
    pub aux: [u8; 32],
    /// u1, u2 and uT, each plus its blind
    pub sums: [F; 3],
}

/// What the maker proves, in zero knowledge, about its secret and its five sums: given the public values (`inputs`), a
/// commitment to the five sums and the three blinded sums a checker holds against the file. `None` when the secret is
/// not one of these commitments, the coins do not fit, or the masked scalar or the point is not the secret's. Here it
/// runs in the clear: the proof of it is the part not built. It reads the system through `Dims` alone and the file
/// through its masked scalar alone. Its work is the stream of r, one multiplication an unknown, and one exponentiation.
///
/// `key` gives the bytes' key of [kappa]_T (`grid::key_of` of the encoding), the statement's one group element. It is
/// an argument so that the tests can run the statement over a mock group, and it is PART OF WHAT IS PROVED: a proof is
/// of the program `run(job, bls::key)` (the crate `filecheck-guest`), and a checker verifies it against that program's
/// verification key. A proof of "`statement` returned this" with the function left to the maker would say nothing of
/// the masked scalar (the maker's function could return any pad), so a claim is never taken on such a proof.
#[allow(clippy::too_many_arguments)]
pub fn statement<F: PrimeField>(
    d: &Dims<F>, ctx: &[u8; 32], base: &[u8; 32], seed: &[u8; 32], beacon: &[u8; 32], rseed: &[u8; 32], secret: &[u8; 32], masked: &[u8; 32], point: &[u8; 33], zs: &[F],
    s: &Secret<F>, x: &Aux<F>, key: impl FnOnce(F) -> [u8; 32],
) -> Option<Stated<F>> {
    let c = &s.small;
    if commit_r(&s.rseed) != *rseed || commit_secret(s) != *secret || zs.len() != d.n { return None; }
    let k = factors(d, c)?;
    // tau is none of the points: Z_P(tau) = Z(tau)(tau - rho)
    if x.zt.is_zero() || c.tau == d.rho { return None; }
    // the key, the masked scalar and the share's point: L_rho(tau) = Z(tau) / Z(rho)
    let mut lrho = x.zt * d.lead;
    let mut kappa = k.pik[0] * k.sleg[0] * lrho;
    let mut pad = key(kappa);
    let fits = !masked.iter().zip(pad).zip(s.scalar).any(|((m, k), x)| *m != k ^ x);
    pad.zeroize();
    if !fits || point_of(&s.scalar)? != *point { return None; }
    // the two sums, with r from the seed, the beacon and the context summed under sigma's powers
    let w = Weights::derive(seed, d);
    let mut rs = r_sum(&s.rseed, beacon, ctx, d.g, d.unknowns, w.sigma)?;
    let (mut t1, mut t2) = sums_of(d, &w, zs, c, &k, x, rs)?;
    // the pins, each under its fold weight: the five sums are committed to first
    let aux = commit_aux(&s.salt, base, x);
    let mu = Fold::<F>::derive(seed, &aux);
    let mut gamma = k.pik[CELL.0] * k.sleg[CELL.1];
    let [mut b1, mut b2, mut bt] = blinds::<F>(&s.blind, base);
    let (mut iz, mut iz1) = (c.zeta.inverse()?, c.zeta1.inverse()?);
    let sums = [
        t1 + mu.y * c.zeta2 * x.ys + b1,
        t2 + gamma * (mu.pz * x.zt * iz + mu.p0 * x.z0t * iz1) + b2,
        gamma * x.zt * (mu.a * x.as_ + mu.b * x.bs + mu.l * (lrho + w.mix * x.z0t)) + mu.k * c.alpha * kappa + bt,
    ];
    // what this made of the coins is wiped as far as a program reaches (not a copy the compiler made; and a prover that
    // runs this holds the whole run: the machine a maker proves on is what it wipes)
    for f in [&mut lrho, &mut kappa, &mut rs, &mut t1, &mut t2, &mut gamma, &mut b1, &mut b2, &mut bt, &mut iz, &mut iz1] { f.zeroize(); }
    Some(Stated { aux, sums })
}

/// Everything `statement` takes, in one piece: what a maker hands the program that proves it. The public values first,
/// then the secret and the five sums.
pub struct Job<F: PrimeField> {
    pub d: Dims<F>,
    pub ctx: [u8; 32],
    pub base: [u8; 32],
    pub seed: [u8; 32],
    pub beacon: [u8; 32],
    pub rseed: [u8; 32],
    pub secret: [u8; 32],
    pub masked: [u8; 32],
    pub point: [u8; 33],
    pub zs: Vec<F>,
    pub s: Secret<F>,
    pub x: Aux<F>,
}

fn field<F: PrimeField>(v: &mut Vec<u8>, x: &F) { x.serialize_compressed(&mut *v).expect("a vector takes every write"); }

/// a reader over a job's bytes; every read is `None` past the end
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        if self.0.len() < N { return None; }
        let (a, b) = self.0.split_at(N);
        self.0 = b;
        a.try_into().ok()
    }
    fn size(&mut self) -> Option<usize> { usize::try_from(u64::from_le_bytes(self.take()?)).ok() }
    /// a field element in its canonical bytes: a value not below the modulus is refused
    fn field<F: PrimeField>(&mut self) -> Option<F> {
        let n = F::zero().compressed_size();
        if self.0.len() < n { return None; }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        F::deserialize_compressed(a).ok()
    }
}

impl<F: PrimeField> Job<F> {
    pub fn to_bytes(&self) -> Vec<u8> {
        let d = &self.d;
        let mut v = Vec::new();
        for x in [d.unknowns, d.n, d.k1, d.k2, d.jq, d.jr, d.dq, d.dr, d.nu] { v.extend_from_slice(&(x as u64).to_le_bytes()); }
        v.extend_from_slice(&d.g.to_le_bytes());
        for x in [&d.c0, &d.omega, &d.rho, &d.lead] { field(&mut v, x); }
        for b in [&self.ctx, &self.base, &self.seed, &self.beacon, &self.rseed, &self.secret, &self.masked] { v.extend_from_slice(b); }
        v.extend_from_slice(&self.point);
        v.extend_from_slice(&(self.zs.len() as u64).to_le_bytes());
        for z in &self.zs { field(&mut v, z); }
        for x in &self.s.small.list() { field(&mut v, x); }
        for b in [&self.s.rseed, &self.s.salt, &self.s.blind, &self.s.scalar] { v.extend_from_slice(b); }
        for x in [&self.x.ys, &self.x.as_, &self.x.bs, &self.x.zt, &self.x.z0t] { field(&mut v, x); }
        v
    }

    /// `None` for bytes that are not a job's: short, long, or with a field element out of range
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let mut sizes = [0usize; 9];
        for x in sizes.iter_mut() { *x = r.size()?; }
        let [unknowns, n, k1, k2, jq, jr, dq, dr, nu] = sizes;
        let g = u64::from_le_bytes(r.take()?);
        let d = Dims { unknowns, n, c0: r.field()?, omega: r.field()?, k1, k2, jq, jr, dq, dr, nu, rho: r.field()?, lead: r.field()?, g };
        let (ctx, base, seed, beacon, rseed, secret, masked) = (r.take()?, r.take()?, r.take()?, r.take()?, r.take()?, r.take()?, r.take()?);
        let point = r.take()?;
        let count = r.size()?;
        if count > r.0.len() { return None; }
        let zs = (0..count).map(|_| r.field()).collect::<Option<Vec<F>>>()?;
        let mut list = [F::zero(); 16];
        for x in list.iter_mut() { *x = r.field()?; }
        let s = Secret { small: Small::from_list(list), rseed: r.take()?, salt: r.take()?, blind: r.take()?, scalar: r.take()? };
        for x in list.iter_mut() { x.zeroize(); }
        let x = Aux { ys: r.field()?, as_: r.field()?, bs: r.field()?, zt: r.field()?, z0t: r.field()? };
        if !r.0.is_empty() { return None; }
        Some(Job { d, ctx, base, seed, beacon, rseed, secret, masked, point, zs, s, x })
    }
}

/// What a proof of `statement` makes public, as bytes: the digest of the public values it is for (`inputs`), then what
/// the statement gave out: its commitment to the five sums, and the three blinded sums. `None` as `statement`. The
/// digest is made here, of the very values the statement ran on: a proof of this is for those public values and no
/// others, every one of them (the sizes, the context, the beacon, the commitments, the masked scalar, the point, the
/// forms at sigma's powers).
pub fn run<F: PrimeField>(job: &Job<F>, key: impl FnOnce(F) -> [u8; 32]) -> Option<Vec<u8>> {
    let out = statement(&job.d, &job.ctx, &job.base, &job.seed, &job.beacon, &job.rseed, &job.secret, &job.masked, &job.point, &job.zs, &job.s, &job.x, key)?;
    Some(public_values(&inputs(&job.d, &job.ctx, &job.base, &job.seed, &job.beacon, &job.rseed, &job.secret, &job.masked, &job.point, &job.zs), &out))
}

/// the bytes `run` gives, from the two sides' own values: a checker makes them from the inputs it derived and the claim
pub fn public_values<F: PrimeField>(inputs: &[u8; 32], out: &Stated<F>) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 + 3 * 32);
    v.extend_from_slice(inputs);
    v.extend_from_slice(&out.aux);
    for u in &out.sums { field(&mut v, u); }
    v
}

/// The statement's one group element over BLS12-381, the curve locks are made on: the key of [kappa]_T.
#[cfg(feature = "bls")]
pub mod bls {
    use ark_bls12_381::{Fq12, Fr};
    use ark_ff::{CyclotomicMultSubgroup, PrimeField};
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

    /// e(G1, G2) for the two generators, in arkworks' bytes: the element the library's GT encoding multiplies (its
    /// tests hold this to the pairing). A program that proves the statement has it as a constant: a pairing is many
    /// times the cost of the exponentiation it is here for.
    pub const GT_GENERATOR: [u8; 576] = [
        0xb6, 0x89, 0x17, 0xca, 0xaa, 0x05, 0x43, 0xa8, 0x08, 0xc5, 0x39, 0x08, 0xf6, 0x94, 0xd1, 0xb6, 0xe7, 0xb3, 0x8d, 0xe9, 0x0c, 0xe9, 0xd8, 0x3d,
        0x50, 0x5c, 0xa1, 0xef, 0x1b, 0x44, 0x2d, 0x27, 0x27, 0xd7, 0xd0, 0x68, 0x31, 0xd8, 0xb2, 0xa7, 0x92, 0x0a, 0xfc, 0x71, 0xd8, 0xeb, 0x50, 0x12,
        0x0f, 0x17, 0xa0, 0xea, 0x98, 0x2a, 0x88, 0x59, 0x1d, 0x9f, 0x43, 0x50, 0x3e, 0x94, 0xa8, 0xf1, 0xab, 0xaf, 0x2e, 0x45, 0x89, 0xf6, 0x5a, 0xaf,
        0xb7, 0x92, 0x3c, 0x48, 0x45, 0x40, 0xa8, 0x68, 0x88, 0x34, 0x32, 0xa5, 0xc6, 0x0e, 0x75, 0x86, 0x0b, 0x11, 0xe5, 0x46, 0x5b, 0x1c, 0x9a, 0x08,
        0x87, 0x3e, 0xc2, 0x9e, 0x84, 0x4c, 0x1c, 0x88, 0x8c, 0xb3, 0x96, 0x93, 0x30, 0x57, 0xff, 0xdd, 0x54, 0x1b, 0x03, 0xa5, 0x22, 0x0e, 0xda, 0x16,
        0xb2, 0xb3, 0xa6, 0x72, 0x8e, 0xa6, 0x78, 0x03, 0x4c, 0xe3, 0x9c, 0x68, 0x39, 0xf2, 0x03, 0x97, 0x20, 0x2d, 0x7c, 0x5c, 0x44, 0xbb, 0x68, 0x13,
        0x4f, 0x93, 0x19, 0x3c, 0xec, 0x21, 0x50, 0x31, 0xb1, 0x73, 0x99, 0x57, 0x7a, 0x1d, 0xe5, 0xff, 0x1f, 0x5b, 0x06, 0x66, 0xbd, 0xd8, 0x90, 0x7c,
        0x61, 0xa7, 0x65, 0x1e, 0x4e, 0x79, 0xe0, 0x37, 0x29, 0x51, 0x50, 0x5a, 0x07, 0xfa, 0x73, 0xc2, 0x57, 0x88, 0xdb, 0x6e, 0xb8, 0x02, 0x35, 0x19,
        0xa5, 0xaa, 0x97, 0xb5, 0x1f, 0x1c, 0xad, 0x1d, 0x43, 0xd8, 0xaa, 0xbb, 0xff, 0x4d, 0xc3, 0x19, 0xc7, 0x9a, 0x58, 0xca, 0xfc, 0x03, 0x52, 0x18,
        0x74, 0x7c, 0x2f, 0x75, 0xda, 0xf8, 0xf2, 0xfb, 0x7c, 0x00, 0xc4, 0x4d, 0xa8, 0x5b, 0x12, 0x91, 0x13, 0x17, 0x3d, 0x47, 0x22, 0xf5, 0xb2, 0x01,
        0xb6, 0xb4, 0x45, 0x40, 0x62, 0xe9, 0xea, 0x8b, 0xa7, 0x8c, 0x5c, 0xa3, 0xca, 0xda, 0xf7, 0x23, 0x8b, 0x47, 0xba, 0xce, 0x5c, 0xe5, 0x61, 0x80,
        0x4a, 0xe1, 0x6b, 0x8f, 0x4b, 0x63, 0xda, 0x46, 0x45, 0xb8, 0x45, 0x7a, 0x93, 0x79, 0x3c, 0xbd, 0x64, 0xa7, 0x25, 0x4f, 0x15, 0x07, 0x81, 0x01,
        0x9d, 0xe8, 0x7e, 0xe4, 0x26, 0x82, 0x94, 0x0f, 0x3e, 0x70, 0xa8, 0x86, 0x83, 0xd5, 0x12, 0xbb, 0x2c, 0x3f, 0xb7, 0xb2, 0x43, 0x4d, 0xa5, 0xde,
        0xdb, 0xb2, 0xd0, 0xb3, 0xfb, 0x84, 0x87, 0xc8, 0x4d, 0xa0, 0xd5, 0xc3, 0x15, 0xbd, 0xd6, 0x9c, 0x46, 0xfb, 0x05, 0xd2, 0x37, 0x63, 0xf2, 0x19,
        0x1a, 0xab, 0xd5, 0xd5, 0xc2, 0xe1, 0x2a, 0x10, 0xb8, 0xf0, 0x02, 0xff, 0x68, 0x1b, 0xfd, 0x1b, 0x2e, 0xe0, 0xbf, 0x61, 0x9d, 0x80, 0xd2, 0xa7,
        0x95, 0xeb, 0x22, 0xf2, 0xaa, 0x7b, 0x85, 0xd5, 0xff, 0xb6, 0x71, 0xa7, 0x0c, 0x94, 0x80, 0x9f, 0x0d, 0xaf, 0xc5, 0xb7, 0x3e, 0xa2, 0xfb, 0x06,
        0x57, 0xba, 0xe2, 0x33, 0x73, 0xb4, 0x93, 0x1b, 0xc9, 0xfa, 0x32, 0x1e, 0x88, 0x48, 0xef, 0x78, 0x89, 0x4e, 0x98, 0x7b, 0xff, 0x15, 0x0d, 0x7d,
        0x67, 0x1a, 0xee, 0x30, 0xb3, 0x93, 0x1a, 0xc8, 0xc5, 0x0e, 0x0b, 0x3b, 0x08, 0x68, 0xef, 0xfc, 0x38, 0xbf, 0x48, 0xcd, 0x24, 0xb4, 0xb8, 0x11,
        0xa2, 0x99, 0x5a, 0xc2, 0xa0, 0x91, 0x22, 0xbe, 0xd9, 0xfd, 0x9f, 0xa0, 0xc5, 0x10, 0xa8, 0x7b, 0x10, 0x29, 0x08, 0x36, 0xad, 0x06, 0xc8, 0x20,
        0x33, 0x97, 0xb5, 0x6a, 0x78, 0xe9, 0xa0, 0xc6, 0x1c, 0x77, 0xe5, 0x6c, 0xcb, 0x4f, 0x1b, 0xc3, 0xd3, 0xfc, 0xae, 0xa7, 0x55, 0x0f, 0x35, 0x03,
        0xef, 0xe3, 0x0f, 0x2d, 0x24, 0xf0, 0x08, 0x91, 0xcb, 0x45, 0x62, 0x06, 0x05, 0xfc, 0xfa, 0xa4, 0x29, 0x26, 0x87, 0xb3, 0xa7, 0xdb, 0x7c, 0x1c,
        0x05, 0x54, 0xa9, 0x35, 0x79, 0xe8, 0x89, 0xa1, 0x21, 0xfd, 0x8f, 0x72, 0x64, 0x9b, 0x24, 0x02, 0x99, 0x6a, 0x08, 0x4d, 0x23, 0x81, 0xc5, 0x04,
        0x31, 0x66, 0x67, 0x3b, 0x38, 0x49, 0xe4, 0xfd, 0x1e, 0x7e, 0xe4, 0xaf, 0x24, 0xaa, 0x8e, 0xd4, 0x43, 0xf5, 0x6d, 0xfd, 0x6b, 0x68, 0xff, 0xde,
        0x44, 0x35, 0xa9, 0x2c, 0xd7, 0xa4, 0xac, 0x3b, 0xc7, 0x7e, 0x1a, 0xd0, 0xcb, 0x72, 0x86, 0x06, 0xcf, 0x08, 0xbf, 0x63, 0x86, 0xe5, 0x41, 0x0f,
    ];

    /// the bytes of [kappa]_T, as the library's GT encoding gives them: one exponentiation in the cyclotomic subgroup
    pub fn gt_bytes(kappa: Fr) -> Vec<u8> {
        let g = Fq12::deserialize_compressed(&GT_GENERATOR[..]).expect("twelve field elements");
        let k = g.cyclotomic_exp(kappa.into_bigint());
        let mut v = Vec::with_capacity(576);
        k.serialize_compressed(&mut v).expect("a vector takes every write");
        v
    }

    /// the pad of the masked scalar: `key_of_bytes` of [kappa]_T
    pub fn key(kappa: Fr) -> [u8; 32] { super::key_of_bytes(&gt_bytes(kappa)) }
}
