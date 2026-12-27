//! The file check (`filecheck`): an honest file passes and opens, and a file that differs from the encryption in any one
//! element, in its range, in its shape, in what it says of the share, or all through in the values its elements are made
//! of, does not. `statement` runs in the clear here, in the place of the proof a maker would give of it, and a cheating
//! maker is given what a proof would give it: it hands the statement whatever five sums it likes (`fitted`), and the
//! statement works them into what it gives out, for the checker's three equations to hold or not.
use ark_ff::{Field, One, UniformRand, Zero};
use rand::{rngs::StdRng, Rng, SeedableRng};
use tacit_taxis::ext::Ext;
use tacit_taxis::filecheck::*;
use tacit_taxis::forms::Forms;
use tacit_taxis::grid::{decrypt, encrypt, key_of, sample, Ciphertext, Coins, Grid, LegKind};
use tacit_taxis::group::{Encoding, Mock};
use tacit_taxis::opening::Qap;
use tacit_taxis::pairing::{Bilinear, Bls12, MockPairing};
use tacit_taxis::system::{dot, Constraint, System};
use tacit_taxis::weights2::forms;

type Fr = ark_bls12_381::Fr;
type MockFile = Ciphertext<Fr, MockPairing>;

fn planted(rng: &mut StdRng, n: usize, m: usize, fmax: usize) -> (System<Fr>, Vec<bool>) {
    let w: Vec<bool> = (0..=n).map(|i| i == 0 || rng.gen_bool(0.5)).collect();
    let wf: Vec<Fr> = w.iter().map(|&b| if b { Fr::one() } else { Fr::zero() }).collect();
    let sparse = |rng: &mut StdRng| -> Vec<Fr> { (0..=n).map(|_| if rng.gen_bool(0.3) { Fr::rand(rng) } else { Fr::zero() }).collect() };
    let mut cons = Vec::new();
    for _ in 0..m {
        let f = rng.gen_range(1..=fmax);
        let prods: Vec<(Vec<Fr>, Vec<Fr>)> = (0..f).map(|_| (sparse(rng), sparse(rng))).collect();
        let lhs: Fr = prods.iter().map(|(a, b)| dot(a, &wf) * dot(b, &wf)).sum();
        let mut c = sparse(rng);
        let cw = dot(&c, &wf);
        c[0] += lhs - cw;
        cons.push(Constraint::dense(prods, c));
    }
    (System::with_booleanity(n, cons), w)
}

/// one lock's public side
struct Lock { q: Qap<Fr>, ext: Ext<Fr>, grid: Grid, phi: Vec<Vec<Fr>>, g: u64, w: Vec<bool>, beacon: [u8; 32], context: Vec<u8> }

fn lock_of(rng: &mut StdRng, n: usize, k1: usize, k2: usize, jq: usize, jr: usize, g: u64, cosets: bool) -> Lock {
    let ext = Ext::new(n, Fr::from(5u64));
    // The cosets take up to four products a constraint, and their chunks divide the four constraints. The layout of
    // pairs of points takes one product, and every constraint is a test there, Booleanity too: three and the nine
    // unknowns' make twelve, which 1, 2 and 4 divide
    let (s, w) = if cosets { planted(rng, 9, 4, 4) } else { planted(rng, 9, 3, 1) };
    assert_eq!((if cosets { s.core().len() } else { s.constraints.len() }) % jr, 0, "J' divides the tests");
    let q = if cosets { Qap::setup_cosets(&s) } else { Qap::setup(&s) };
    let phi = forms::<Fr, _>(rng, s.n + 1, n);
    Lock { q, ext, grid: Grid::new(n, k1, k2).chunks(jq, jr), phi, g, w, beacon: rng.gen(), context: b"a lock, a maker, a point".to_vec() }
}
fn lock(rng: &mut StdRng, n: usize, k1: usize, k2: usize, jq: usize, jr: usize, g: u64) -> Lock { lock_of(rng, n, k1, k2, jq, jr, g, true) }
fn dims(l: &Lock) -> Dims<Fr> { dims_of(&l.q, &l.ext, &l.grid, l.g) }

/// a maker as the flow has it: the seed of its r first, then r from it and the beacon, the rest of the coins drawn
struct Maker { coins: Coins<Fr>, s: Secret<Fr> }

fn maker(rng: &mut StdRng, l: &Lock) -> Maker {
    let rseed: [u8; 32] = rng.gen();
    let mut coins = sample(rng, &l.q, &l.ext, &l.grid, l.g);
    coins.r = beacon_r(&rseed, &l.beacon, &context_of(&l.context), l.g, l.q.n).unwrap();
    let scalar = loop { let x: [u8; 32] = rng.gen(); if point_of(&x).is_some() { break x; } };
    Maker { s: Secret { small: small_of(&coins), rseed, salt: rng.gen(), blind: rng.gen(), scalar }, coins }
}
fn point(m: &Maker) -> [u8; 33] { point_of(&m.s.scalar).unwrap() }
fn file<P: Bilinear<Fr>>(l: &Lock, m: &Maker) -> Ciphertext<Fr, P> { encrypt(&l.q, &l.ext, &l.grid, &l.phi, l.g, &m.coins, m.s.scalar) }
/// A claim whose five sums are the maker's coins', with no test of the maker's own (`claim_with`): on an honest file it
/// is the honest maker's claim (`claim`), and on any other it is what a maker that does not check itself gives out.
fn claim_of<P: Bilinear<Fr>>(l: &Lock, m: &Maker, ct: &Ciphertext<Fr, P>) -> Option<Claim<Fr, P>> {
    claim_with(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, ct, &point(m), &m.s, |w, _| aux(&l.q, &m.coins, w))
}
/// the checker has the maker's commitment to its seed from before the beacon
fn passes<P: Bilinear<Fr>>(l: &Lock, m: &Maker, ct: &Ciphertext<Fr, P>, c: &Claim<Fr, P>) -> bool {
    check(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &commit_r(&m.s.rseed), ct, &point(m), c)
}

/// The five sums a file pins, read back from what a checker reads off it: with exponents in the clear (`Mock`), a
/// maker who knows its coins can hand its statement exactly these, whatever it did to the file. On an honest file they
/// are the coins' own.
fn fitted(l: &Lock, m: &Maker, pv: &Public<Fr, MockPairing>) -> Option<Aux<Fr>> {
    let c = &m.s.small;
    let gamma = cell_gamma(&dims(l), c)?;
    let (zt, z0t) = (pv.pz.0 * c.zeta * gamma.inverse()?, pv.p0.0 * c.zeta1 * gamma.inverse()?);
    let gz = (gamma * zt).inverse()?;
    Some(Aux { ys: pv.y.0 * c.zeta2.inverse()?, as_: pv.ga.0 * gz, bs: pv.gb.0 * gz, zt, z0t })
}
/// the claim of a maker who hands its statement the sums `change` makes of the fitted ones
fn claim_fitted(l: &Lock, m: &Maker, ct: &MockFile, change: impl FnOnce(&Weights<Fr>, &mut Aux<Fr>)) -> Option<Claim<Fr, MockPairing>> {
    claim_with(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, ct, &point(m), &m.s, |w, pv| {
        let mut x = fitted(l, m, pv)?;
        change(w, &mut x);
        Some(x)
    })
}
/// a file does not pass: not with the claim made for the honest file, not with a fresh claim from the coins' own sums,
/// and not with one from the sums fitted to it
fn refused(l: &Lock, m: &Maker, ct: &MockFile, honest: &Claim<Fr, MockPairing>, what: &str) {
    assert!(!passes(l, m, ct, honest), "{what}: the honest file's claim");
    if let Some(c) = claim_of(l, m, ct) { assert!(!passes(l, m, ct, &c), "{what}: a fresh claim"); }
    if let Some(c) = claim_fitted(l, m, ct, |_, _| {}) { assert!(!passes(l, m, ct, &c), "{what}: a claim with fitted sums"); }
}

/// the row factors and the leg factors of a maker's coins, as `encrypt` has them
fn factors(l: &Lock, c: &Coins<Fr>) -> (Vec<Fr>, Vec<Fr>) {
    let om = l.ext.omega;
    let pik = (0..l.grid.k1).map(|k1| c.pi * c.ups.pow([2 * k1 as u64]) * (Fr::one() + c.eps * om.pow([2 * k1 as u64]))).collect();
    let sleg = l.grid.legs().iter().map(|leg| (match leg.kind { LegKind::E => c.s[0], LegKind::O => c.s[1], LegKind::V => c.s[2] }) * c.ups.pow([leg.exp as u64])).collect();
    (pik, sleg)
}

#[test]
fn an_honest_file_passes_and_opens_to_the_scalar() {
    let mut rng = StdRng::seed_from_u64(2601);
    for (n, k1, k2, jq, jr) in [(4usize, 1usize, 2usize, 1usize, 1usize), (4, 2, 1, 2, 1), (8, 2, 2, 3, 2), (8, 4, 1, 1, 1), (16, 4, 2, 5, 4)] {
        for cosets in [true, false] {
            let l = lock_of(&mut rng, n, k1, k2, jq, jr, 256, cosets);
            let m = maker(&mut rng, &l);
            let ct: MockFile = file(&l, &m);
            let c = claim_of(&l, &m, &ct).expect("the maker's statement holds");
            assert!(passes(&l, &m, &ct, &c), "n {n}, K1 {k1}, K2 {k2}, J {jq}, J' {jr}, cosets {cosets}");
            let (opened, _) = decrypt(&l.q, &l.ext, &l.grid, &l.phi, &ct, &l.w).expect("a witness opens it");
            assert_eq!(opened, m.s.scalar);
            assert_eq!(point_of(&opened), Some(point(&m)));
        }
    }
}

/// the identities the check stands on, with no blind: the two sums of the file are the encodings of what `sums` gives,
/// what a checker reads off the file pins the maker's five sums to its coins' own, and the sizes name the file's lists
#[test]
fn the_sums_of_the_file_are_the_sums_of_its_exponents() {
    let mut rng = StdRng::seed_from_u64(2602);
    for (n, k1, k2, jq, jr, cosets) in [(8usize, 2usize, 2usize, 3usize, 2usize, true), (4, 2, 1, 1, 1, true), (8, 1, 4, 4, 4, true), (8, 2, 2, 2, 2, false)] {
        let l = lock_of(&mut rng, n, k1, k2, jq, jr, 1 << 20, cosets);
        let m = maker(&mut rng, &l);
        let ct: MockFile = file(&l, &m);
        let d = dims(&l);
        assert!(d.rem().eq((0..d.dr).filter(|k| l.q.allowed(*k))), "the remainder powers of the file");
        assert!(shape(&d, &ct));
        for _ in 0..3 {
            let w = Weights::derive(&rng.gen(), &d);
            let pass = combination(&d, &ct, &w).unwrap();
            let pv = public(&l.q, &l.phi, &d, &ct, &w, pass.y).unwrap();
            let x = aux(&l.q, &m.coins, &w).unwrap();
            assert!(fitted(&l, &m, &pv).unwrap().same(&x), "the pins give the coins' sums back");
            assert_eq!(pv.zs, l.phi.apply(&geometric(w.sigma, l.q.n + 1)));
            let rs = m.coins.r.iter().rev().fold(Fr::zero(), |acc, r| acc * w.sigma + Fr::from(*r));
            let (t1, t2) = sums(&d, &w, &pv.zs, &m.s.small, &x, rs).unwrap();
            assert_eq!((pass.t1, pass.t2), (Mock(t1), Mock(t2)), "n {n}, K1 {k1}, K2 {k2}, J {jq}, J' {jr}, cosets {cosets}");
        }
    }
}

type Break = (&'static str, Box<dyn Fn(&mut MockFile)>);

/// every list of the file, its first, a middle and its last element, the alpha-copies too: one element off by one and
/// the file does not pass
#[test]
fn a_file_with_one_element_changed_does_not_pass() {
    let mut rng = StdRng::seed_from_u64(2603);
    let l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let m = maker(&mut rng, &l);
    let good: MockFile = file(&l, &m);
    let c = claim_of(&l, &m, &good).unwrap();
    assert!(passes(&l, &m, &good, &c));
    let one = Mock(Fr::one());
    let n1 = l.q.n + 1;
    let mut breaks: Vec<Break> = vec![];
    for (k1, i) in [(0usize, 0usize), (0, n1 - 1), (1, n1 / 2), (1, n1 - 1)] {
        for e in 0..2 { breaks.push(("f", Box::new(move |ct| ct.f[k1][i][e] = ct.f[k1][i][e].add(one)))); }
    }
    for (leg, j) in [(0usize, 0usize), (0, n1 - 1), (1, 1), (3, n1 / 2), (5, n1 - 1)] {
        for e in 0..2 {
            breaks.push(("h", Box::new(move |ct| ct.h[leg][j][e] = ct.h[leg][j][e].add(one))));
            breaks.push(("ah", Box::new(move |ct| ct.ah[leg][j][e] = ct.ah[leg][j][e].add(one))));
        }
    }
    for at in [0usize, 1, 2] {
        let pick = move |len: usize| match at { 0 => 0, 1 => len / 2, _ => len - 1 };
        breaks.push(("quo", Box::new(move |ct| { let k = pick(ct.quo.len()); ct.quo[k] = ct.quo[k].add(one); })));
        breaks.push(("rem", Box::new(move |ct| { let k = pick(ct.rem.len()); ct.rem[k].1 = ct.rem[k].1.add(one); })));
        breaks.push(("ycol", Box::new(move |ct| { let k = pick(ct.ycol.len()); ct.ycol[k] = ct.ycol[k].add(one); })));
        breaks.push(("s", Box::new(move |ct| { let k = pick(ct.s.len()); ct.s[k] = ct.s[k].add(one); })));
        breaks.push(("as", Box::new(move |ct| { let k = pick(ct.as_.len()); ct.as_[k] = ct.as_[k].add(one); })));
    }
    // the cell the pins use, (0, 1), its first base and a later one, among them
    for (k1, leg, j) in [(0usize, 0usize, 0usize), (0, 1, 0), (0, 1, 2), (1, 5, 2), (0, 3, 1)] {
        breaks.push(("bquo", Box::new(move |ct| ct.bquo[k1][leg][j] = ct.bquo[k1][leg][j].add(one))));
        breaks.push(("abquo", Box::new(move |ct| ct.abquo[k1][leg][j] = ct.abquo[k1][leg][j].add(one))));
    }
    for (k1, leg, j) in [(0usize, 0usize, 0usize), (0, 1, 0), (0, 1, 1), (1, 5, 1)] {
        breaks.push(("brem", Box::new(move |ct| ct.brem[k1][leg][j] = ct.brem[k1][leg][j].add(one))));
        breaks.push(("abrem", Box::new(move |ct| ct.abrem[k1][leg][j] = ct.abrem[k1][leg][j].add(one))));
    }
    for idx in 0..8usize {
        breaks.push(("btie", Box::new(move |ct| { let e = ct.btie[idx].2.len() - 1; ct.btie[idx].2[e] = ct.btie[idx].2[e].add(one); })));
        breaks.push(("abtie", Box::new(move |ct| ct.abtie[idx].2[0] = ct.abtie[idx].2[0].add(one))));
    }
    // two elements off so that an unweighted sum would not see it
    breaks.push(("two f elements, one up and one down", Box::new(move |ct| { ct.f[0][1][0] = ct.f[0][1][0].add(one); ct.f[1][1][0] = ct.f[1][1][0].sub(one); })));
    breaks.push(("an h element moved to its alpha-copy", Box::new(move |ct| { ct.h[1][2][1] = ct.h[1][2][1].add(one); ct.ah[1][2][1] = ct.ah[1][2][1].sub(one); })));
    breaks.push(("two neighbours in a row, one up and one down", Box::new(move |ct| { ct.f[1][3][1] = ct.f[1][3][1].add(one); ct.f[1][4][1] = ct.f[1][4][1].sub(one); })));
    breaks.push(("two quotient powers, one up and one down", Box::new(move |ct| { ct.quo[1] = ct.quo[1].add(one); ct.quo[2] = ct.quo[2].sub(one); })));
    assert!(breaks.len() > 80);
    for (what, f) in breaks {
        let mut ct: MockFile = file(&l, &m);
        f(&mut ct);
        refused(&l, &m, &ct, &c, what);
    }
}

/// what is not a group element: the copy of the key, the masked scalar, the range, and the lists' lengths
#[test]
fn a_file_with_another_key_copy_mask_range_or_shape_does_not_pass() {
    let mut rng = StdRng::seed_from_u64(2604);
    let l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let m = maker(&mut rng, &l);
    let good: MockFile = file(&l, &m);
    let c = claim_of(&l, &m, &good).unwrap();
    let one = Mock(Fr::one());
    let breaks: Vec<Break> = vec![
        ("the copy of the key", Box::new(move |ct| ct.akappa = ct.akappa.add(one))),
        ("a bit of the masked scalar", Box::new(|ct| ct.masked[7] ^= 1)),
        ("the range", Box::new(|ct| ct.g += 1)),
        ("the unknowns", Box::new(|ct| ct.n += 1)),
        ("an f row short", Box::new(|ct| { ct.f.pop(); })),
        ("an f row a pair short", Box::new(|ct| { ct.f[0].pop(); })),
        ("an f row a pair long", Box::new(|ct| { let e = ct.f[1][0]; ct.f[1].push(e); })),
        ("an h leg short", Box::new(|ct| { ct.h.pop(); })),
        ("an ah leg a pair short", Box::new(|ct| { ct.ah[2].pop(); })),
        ("ycol short", Box::new(|ct| { ct.ycol.pop(); })),
        ("s short", Box::new(|ct| { ct.s.pop(); })),
        ("as long", Box::new(|ct| { let e = ct.as_[0]; ct.as_.push(e); })),
        ("a quotient power short", Box::new(|ct| { ct.quo.pop(); })),
        ("a quotient power long", Box::new(|ct| { let e = ct.quo[0]; ct.quo.push(e); })),
        ("a remainder power short", Box::new(|ct| { ct.rem.pop(); })),
        ("a remainder power under another exponent", Box::new(|ct| ct.rem[1].0 += 1)),
        ("a quotient cell a chunk short", Box::new(|ct| { ct.bquo[0][0].pop(); })),
        ("the pins' quotient cell a chunk short", Box::new(|ct| { ct.bquo[0][1].pop(); })),
        ("a remainder cell a chunk long", Box::new(|ct| { let e = ct.abrem[1][1][0]; ct.abrem[1][1].push(e); })),
        ("a tie list short", Box::new(|ct| { ct.btie[3].2.pop(); })),
        ("a tie list under another name", Box::new(|ct| { ct.abtie[2].1 = 0; })),
        ("the tie lists in another order", Box::new(|ct| ct.btie.swap(0, 1))),
    ];
    for (what, f) in breaks {
        let mut ct: MockFile = file(&l, &m);
        f(&mut ct);
        refused(&l, &m, &ct, &c, what);
    }
}

/// A file that is wrong all through, consistently: every element made, as `encrypt` makes it, of a value that is not the
/// coins'. No element stands out, and the two sums match once the maker hands its statement the wrong value too; what
/// refuses each is the pin or the pass-through that holds that value to the file's quotient powers, in the checker's
/// equations under the fold weights.
#[test]
fn a_file_made_of_other_columns_points_or_powers_does_not_pass() {
    let mut rng = StdRng::seed_from_u64(2609);
    let l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let m = maker(&mut rng, &l);
    let good: MockFile = file(&l, &m);
    let honest = claim_of(&l, &m, &good).unwrap();
    assert!(passes(&l, &m, &good, &honest));
    let (c, n1, d) = (&m.coins, l.q.n + 1, dims(&l));
    let (pik, sleg) = factors(&l, c);
    let inv22 = c.om22.inverse().unwrap();
    // would the two sums match, for a maker free to hand over `x` with nothing holding it to the file?
    let unpinned = |ct: &MockFile, change: &dyn Fn(&Weights<Fr>, &mut Aux<Fr>)| {
        let w = Weights::derive(&[3u8; 32], &d);
        let pass = combination(&d, ct, &w).unwrap();
        let pv = public(&l.q, &l.phi, &d, ct, &w, pass.y).unwrap();
        let mut x = fitted(&l, &m, &pv).unwrap();
        change(&w, &mut x);
        let rs = c.r.iter().rev().fold(Fr::zero(), |acc, r| acc * w.sigma + Fr::from(*r));
        let (t1, t2) = sums(&d, &w, &pv.zs, &m.s.small, &x, rs).unwrap();
        (pass.t1, pass.t2) == (Mock(t1), Mock(t2))
    };

    // columns that are not A(tau): A_i(tau) + delta_i in every f row and every leg
    let delta: Vec<Fr> = (0..n1).map(|_| Fr::rand(&mut rng)).collect();
    let mut ct: MockFile = file(&l, &m);
    for i in 0..n1 {
        for k1 in 0..l.grid.k1 { ct.f[k1][i][1] = ct.f[k1][i][1].add(Mock(pik[k1] * delta[i] * c.om22)); }
        for leg in 0..sleg.len() {
            ct.h[leg][i][0] = ct.h[leg][i][0].add(Mock(sleg[leg] * delta[i]));
            ct.ah[leg][i][0] = ct.ah[leg][i][0].add(Mock(c.alpha * sleg[leg] * delta[i]));
        }
    }
    let shift = |w: &Weights<Fr>, x: &mut Aux<Fr>| x.as_ += delta.iter().rev().fold(Fr::zero(), |acc, v| acc * w.sigma + v);
    assert!(unpinned(&ct, &shift), "the sums match the wrong columns once the maker's sum is theirs");
    let c2 = claim_fitted(&l, &m, &ct, shift).expect("a statement over the sum it was handed");
    assert!(!passes(&l, &m, &ct, &c2), "but that sum is not A_sigma(tau) of the quotient powers' tau: its pin does not hold");
    refused(&l, &m, &ct, &honest, "columns that are not A(tau)");

    // columns that are not B(tau): the second coordinate of every leg, and its share of the first
    let mut ct: MockFile = file(&l, &m);
    for i in 0..n1 { for leg in 0..sleg.len() {
        let (h0, h1) = (-(c.om12 * inv22 * sleg[leg] * delta[i]), sleg[leg] * delta[i] * inv22);
        ct.h[leg][i][0] = ct.h[leg][i][0].add(Mock(h0)); ct.h[leg][i][1] = ct.h[leg][i][1].add(Mock(h1));
        ct.ah[leg][i][0] = ct.ah[leg][i][0].add(Mock(c.alpha * h0)); ct.ah[leg][i][1] = ct.ah[leg][i][1].add(Mock(c.alpha * h1));
    } }
    let shift = |w: &Weights<Fr>, x: &mut Aux<Fr>| x.bs += delta.iter().rev().fold(Fr::zero(), |acc, v| acc * w.sigma + v);
    assert!(unpinned(&ct, &shift));
    let c2 = claim_fitted(&l, &m, &ct, shift).expect("a statement over the sum it was handed");
    assert!(!passes(&l, &m, &ct, &c2), "that sum is not B_sigma(tau)");
    refused(&l, &m, &ct, &honest, "columns that are not B(tau)");

    // a Z(tau) that is not tau's: every quotient base scaled, and the key, its copy and the masked scalar with it
    let scale = Fr::from(3u64);
    let kappa = pik[0] * sleg[0] * l.q.tree.lagrange_at(c.tau)[l.q.d() - 1];
    let mut ct: MockFile = file(&l, &m);
    for cube in [&mut ct.bquo, &mut ct.abquo] { for row in cube.iter_mut() { for cell in row.iter_mut() { for e in cell.iter_mut() { *e = e.mul(scale); } } } }
    ct.akappa = Mock(c.alpha * scale * kappa);
    ct.masked = m.s.scalar;
    for (b, k) in ct.masked.iter_mut().zip(key_of::<Fr, Mock<Fr>>(&Mock(scale * kappa))) { *b ^= k; }
    assert!(unpinned(&ct, &|_, _| {}), "the sums match: the fitted Z is the scaled one");
    let c2 = claim_fitted(&l, &m, &ct, |_, _| {}).expect("the key, its copy and the masked scalar are the scaled Z's");
    assert!(!passes(&l, &m, &ct, &c2), "but it is not Z of the quotient powers' tau");
    refused(&l, &m, &ct, &honest, "a Z(tau) that is not tau's");

    // a Z0(tau) that is not tau's: every remainder base scaled
    let mut ct: MockFile = file(&l, &m);
    for cube in [&mut ct.brem, &mut ct.abrem] { for row in cube.iter_mut() { for cell in row.iter_mut() { for e in cell.iter_mut() { *e = e.mul(scale); } } } }
    assert!(unpinned(&ct, &|_, _| {}));
    let c2 = claim_fitted(&l, &m, &ct, |_, _| {}).expect("a statement over the scaled Z0");
    assert!(!passes(&l, &m, &ct, &c2), "it is not Z0 of the quotient powers' tau");
    refused(&l, &m, &ct, &honest, "a Z0(tau) that is not tau's");

    // quotient powers of another tau: the list is consistent in itself, and nothing else in the file is of that tau
    let other = Fr::rand(&mut rng);
    let mut ct: MockFile = file(&l, &m);
    for (k, e) in ct.quo.iter_mut().enumerate() { *e = Mock(c.zeta * other.pow([k as u64])); }
    refused(&l, &m, &ct, &honest, "quotient powers of another tau");

    // a y column of other masks than the rows': the pin takes the column's, and the rows do not match them
    let mut ct: MockFile = file(&l, &m);
    for e in ct.ycol.iter_mut() { *e = e.add(Mock(c.zeta2 * Fr::rand(&mut rng))); }
    refused(&l, &m, &ct, &honest, "a y column of other masks");

    // r that is the maker's own: all at the top of the range, which Dec's search would miss. The statement's r is the
    // stream's, so its sums are another file's
    let mut own = maker(&mut rng, &l);
    own.coins.r = own.coins.r.iter().map(|_| l.g as u128 + 1).collect();
    let ct: MockFile = file(&l, &own);
    let c1 = claim_of(&l, &own, &ct).expect("a statement about the stream's r");
    assert!(!passes(&l, &own, &ct, &c1), "r of the maker's own choosing");
    if let Some(c2) = claim_fitted(&l, &own, &ct, |_, _| {}) { assert!(!passes(&l, &own, &ct, &c2), "r of the maker's own choosing, fitted sums"); }
    // r from another beacon than the lock's
    let mut late = maker(&mut rng, &l);
    late.coins.r = beacon_r(&late.s.rseed, &[9u8; 32], &context_of(&l.context), l.g, l.q.n).unwrap();
    let ct: MockFile = file(&l, &late);
    let c1 = claim_of(&l, &late, &ct).expect("a statement about the stream's r");
    assert!(!passes(&l, &late, &ct, &c1), "r from another beacon");
}

/// the statement refuses a secret that is not the one committed to, a share that is not the point's, and coins outside
/// `sample`'s conditions; and none of the five sums it is handed is free
#[test]
fn the_statement_refuses_a_secret_that_does_not_fit() {
    let mut rng = StdRng::seed_from_u64(2605);
    let l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let m = maker(&mut rng, &l);
    let ct: MockFile = file(&l, &m);
    assert!(claim_of(&l, &m, &ct).is_some());
    let d = dims(&l);
    let (base, seed) = ([6u8; 32], [7u8; 32]);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, &ct, &w).unwrap();
    let pv = public(&l.q, &l.phi, &d, &ct, &w, pass.y).unwrap();
    let x = aux(&l.q, &m.coins, &w).unwrap();
    let stated = |s: &Secret<Fr>, x: &Aux<Fr>, point: &[u8; 33], rseed: [u8; 32], sec: [u8; 32]| {
        statement(&d, &context_of(&l.context), &base, &seed, &l.beacon, &rseed, &sec, &ct.masked, point, &pv.zs, s, x, |kappa| key_of::<Fr, Mock<Fr>>(&Mock(kappa)))
    };
    let (r, c) = (commit_r(&m.s.rseed), commit_secret(&m.s));
    assert!(stated(&m.s, &x, &point(&m), r, c).is_some());
    // another share's point, another commitment
    let other = loop { let s: [u8; 32] = rng.gen(); if let Some(p) = point_of(&s) { break p; } };
    assert!(stated(&m.s, &x, &other, r, c).is_none(), "the scalar is not this point's");
    assert!(stated(&m.s, &x, &point(&m), [1u8; 32], c).is_none(), "not the seed committed to");
    assert!(stated(&m.s, &x, &point(&m), r, [1u8; 32]).is_none(), "not the secret committed to");
    // the statement is a function of what it is given: the same twice, and another commitment to other sums
    let out = stated(&m.s, &x, &point(&m), r, c).unwrap();
    assert_eq!(stated(&m.s, &x, &point(&m), r, c), Some(out.clone()));
    assert_eq!(out.aux, commit_aux(&m.s.salt, &base, &x));
    // each of the five sums off by one: none is free. A Z(tau) that is not the key's the statement itself refuses (the
    // masked scalar is under another key); the others it works into its sums, and the checker's equations do not hold
    let one = Fr::one();
    type Off = (&'static str, Box<dyn Fn(&mut Aux<Fr>)>);
    let offs: Vec<Off> = vec![
        ("ys", Box::new(move |x| x.ys += one)), ("as", Box::new(move |x| x.as_ += one)), ("bs", Box::new(move |x| x.bs += one)),
        ("Z(tau)", Box::new(move |x| x.zt += one)), ("Z0(tau)", Box::new(move |x| x.z0t += one)),
    ];
    for (what, off) in offs {
        let mut y = x.clone();
        off(&mut y);
        let o2 = stated(&m.s, &y, &point(&m), r, c);
        assert_eq!(o2.is_some(), what != "Z(tau)", "{what}");
        if let Some(o2) = o2 { assert!(o2.aux != out.aux && o2.sums != out.sums, "{what}: other sums, another commitment"); }
        let c2 = claim_with(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &ct, &point(&m), &m.s, |w, _| {
            let mut y = aux(&l.q, &m.coins, w)?;
            off(&mut y);
            Some(y)
        });
        assert_eq!(c2.is_some(), what != "Z(tau)", "{what}");
        if let Some(c2) = c2 { assert!(!passes(&l, &m, &ct, &c2), "{what} is pinned"); }
    }
    // coins outside `sample`'s conditions: each would leave a file no witness opens, or one Dec divides by zero on.
    // `sums` is where the statement reads the coins, and it refuses them
    let rs = m.coins.r.iter().rev().fold(Fr::zero(), |acc, r| acc * w.sigma + Fr::from(*r));
    assert!(sums(&d, &w, &pv.zs, &m.s.small, &x, rs).is_some());
    type Spoil = (&'static str, Box<dyn Fn(&mut Small<Fr>, &Lock)>);
    let spoils: Vec<Spoil> = vec![
        ("alpha is zero", Box::new(|s, _| s.alpha = Fr::zero())),
        ("pi is zero", Box::new(|s, _| s.pi = Fr::zero())),
        ("omega22 is zero", Box::new(|s, _| s.om22 = Fr::zero())),
        ("a leg scalar is zero", Box::new(|s, _| s.s[1] = Fr::zero())),
        ("upsilon is zero", Box::new(|s, _| s.ups = Fr::zero())),
        ("zeta is zero", Box::new(|s, _| s.zeta = Fr::zero())),
        ("zeta' is zero", Box::new(|s, _| s.zeta1 = Fr::zero())),
        ("zeta'' is zero", Box::new(|s, _| s.zeta2 = Fr::zero())),
        ("eta is zero", Box::new(|s, _| s.eta[2] = Fr::zero())),
        ("epsilon is zero", Box::new(|s, _| s.eps = Fr::zero())),
        ("epsilon zeroes the first row", Box::new(|s, _| s.eps = -Fr::one())),
        ("epsilon zeroes the second row", Box::new(|s, l| s.eps = -l.ext.omega.pow([2u64]).inverse().unwrap())),
    ];
    for (what, f) in spoils {
        let mut small = m.s.small.clone();
        f(&mut small, &l);
        assert!(sums(&d, &w, &pv.zs, &small, &x, rs).is_none(), "{what}");
        let s = Secret { small, rseed: m.s.rseed, salt: m.s.salt, blind: m.s.blind, scalar: m.s.scalar };
        assert!(stated(&s, &x, &point(&m), r, commit_secret(&s)).is_none(), "{what}: the statement");
    }
    // tau on a point: Z_P(tau) is zero there, and the statement takes neither a zero Z(tau) nor tau = rho
    for (what, tau, zt) in [("tau is the key point", l.q.rho, x.zt), ("tau is a test's point", l.q.pts[3], Fr::zero())] {
        let mut small = m.s.small.clone();
        small.tau = tau;
        let s = Secret { small, rseed: m.s.rseed, salt: m.s.salt, blind: m.s.blind, scalar: m.s.scalar };
        assert!(stated(&s, &Aux { zt, ..x.clone() }, &point(&m), r, commit_secret(&s)).is_none(), "{what}");
    }
}

/// a claim is for one file, one beacon, one context and one point
#[test]
fn a_claim_is_for_its_own_file_beacon_context_and_point() {
    let mut rng = StdRng::seed_from_u64(2606);
    let mut l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let (m1, m2) = (maker(&mut rng, &l), maker(&mut rng, &l));
    let (ct1, ct2): (MockFile, MockFile) = (file(&l, &m1), file(&l, &m2));
    let (c1, c2) = (claim_of(&l, &m1, &ct1).unwrap(), claim_of(&l, &m2, &ct2).unwrap());
    assert!(passes(&l, &m1, &ct1, &c1) && passes(&l, &m2, &ct2, &c2));
    assert!(!passes(&l, &m1, &ct1, &c2) && !passes(&l, &m2, &ct2, &c1), "another honest file's claim");
    assert!(!passes(&l, &m2, &ct1, &c1), "under another share's point");
    // the same claim made twice is the same claim: its blinds are a function of it, so nothing is given away twice
    let again = claim_of(&l, &m1, &ct1).unwrap();
    assert!(again.sums == c1.sums && again.aux == c1.aux && again.blinds == c1.blinds && again.inputs == c1.inputs && again.secret == c1.secret);
    // under another blind key or another salt: another claim, other blinds and other sums, and it passes too
    let mut m1 = m1;
    for other in 0..2 {
        if other == 0 { m1.s.blind = rng.gen(); } else { m1.s.salt = rng.gen(); }
        let c1b = claim_of(&l, &m1, &ct1).unwrap();
        assert!(passes(&l, &m1, &ct1, &c1b) && c1b.sums != c1.sums && c1b.secret != c1.secret);
        assert!(c1b.blinds.0 != c1.blinds.0 && c1b.blinds.1 != c1.blinds.1 && c1b.blinds.2 != c1.blinds.2, "a claim that differs has blinds of its own");
        assert!(c1b.aux != c1.aux, "and its own commitment to the five sums");
        // the sums of one claim under the commitment and blinds of the other: the weights are other weights
        let mixed = Claim { sums: c1.sums, inputs: c1.inputs, ..claim_of(&l, &m1, &ct1).unwrap() };
        assert!(!passes(&l, &m1, &ct1, &mixed), "one claim's sums under another's blinds");
        // a claim under another commitment to the five sums: the fold weights are other weights
        let other_fold = Claim { aux: [5u8; 32], ..claim_of(&l, &m1, &ct1).unwrap() };
        assert!(!passes(&l, &m1, &ct1, &other_fold), "sums made under one fold, checked under another");
        // and a blind's element that is not the blind's: a constant in an equation of weighted terms
        for which in 0..3 {
            let mut bad = claim_of(&l, &m1, &ct1).unwrap();
            let one = Mock(Fr::one());
            match which { 0 => bad.blinds.0 = bad.blinds.0.add(one), 1 => bad.blinds.1 = bad.blinds.1.add(one), _ => bad.blinds.2 = bad.blinds.2.add(one) }
            assert!(!passes(&l, &m1, &ct1, &bad), "blind element {which}");
        }
    }
    // a seed that is not the one the checker has from before the beacon: r of the maker's choosing after it
    let mut late = maker(&mut rng, &l);
    let registered = commit_r(&late.s.rseed);
    late.s.rseed = rng.gen();
    late.coins.r = beacon_r(&late.s.rseed, &l.beacon, &context_of(&l.context), l.g, l.q.n).unwrap();
    let ctl: MockFile = file(&l, &late);
    let cl = claim_of(&l, &late, &ctl).expect("a statement about its new seed");
    assert!(passes(&l, &late, &ctl, &cl), "to a checker that takes the new commitment it is a claim like any other");
    assert!(!check(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &registered, &ctl, &point(&late), &cl), "but not to one that kept the first");
    // moved to another context or beacon, the honest claim is for nothing
    l.context = b"another lock".to_vec();
    assert!(!passes(&l, &m1, &ct1, &c1), "another context");
    l.context = b"a lock, a maker, a point".to_vec();
    assert!(passes(&l, &m1, &ct1, &c1));
    l.beacon[0] ^= 1;
    assert!(!passes(&l, &m1, &ct1, &c1), "another beacon");
}

/// the statement's crate has the grid's layout: its legs, its tie lists, its key hash
#[test]
fn the_statement_crate_has_the_grids_layout() {
    for (n, k1, k2) in [(4usize, 1usize, 2usize), (8, 2, 2), (16, 4, 2), (4864, 152, 16)] {
        let (ours, theirs) = (legs(k1, k2), Grid::new(n, k1, k2).legs());
        assert_eq!(ours.len(), theirs.len());
        for (a, b) in ours.iter().zip(&theirs) {
            assert_eq!(a.exp, b.exp);
            assert_eq!(format!("{:?}", a.kind), format!("{:?}", b.kind));
        }
    }
    assert_eq!(TIES, tacit_taxis::grid::I);
    let e = Mock(Fr::from(77u64));
    assert_eq!(key_of_bytes(&e.bytes()), key_of::<Fr, Mock<Fr>>(&e));
    let g = <tacit_taxis::pairing::GT as Encoding<Fr>>::enc(Fr::from(77u64));
    assert_eq!(key_of_bytes(&g.bytes()), key_of::<Fr, tacit_taxis::pairing::GT>(&g));
}

/// the statement's key over BLS12-381 is the library's: its constant is the pairing of the generators, and its bytes of
/// [kappa]_T are the GT encoding's
#[test]
fn the_statement_key_over_bls12_381_is_the_librarys() {
    use tacit_taxis::pairing::{G1, G2, GT};
    let mut rng = StdRng::seed_from_u64(2611);
    let one = Bls12::pair(<G1 as Encoding<Fr>>::enc(Fr::one()), <G2 as Encoding<Fr>>::enc(Fr::one()));
    assert_eq!(bls::GT_GENERATOR.to_vec(), one.bytes(), "the constant is e(G1, G2)");
    for kappa in [Fr::zero(), Fr::one(), -Fr::one(), Fr::from(2u64), Fr::rand(&mut rng), Fr::rand(&mut rng)] {
        let e = <GT as Encoding<Fr>>::enc(kappa);
        assert_eq!(bls::gt_bytes(kappa), e.bytes());
        assert_eq!(bls::key(kappa), key_of::<Fr, GT>(&e));
    }
}

/// A job is what `statement` takes, byte for byte, and `run` gives what a checker makes of its own values and the claim.
/// Over BLS12-381 with the statement's own key function, as a proof's program runs it.
#[test]
fn a_job_runs_to_the_claims_public_values() {
    let mut rng = StdRng::seed_from_u64(2612);
    let l = lock(&mut rng, 4, 1, 2, 2, 1, 64);
    let m = maker(&mut rng, &l);
    let ct: Ciphertext<Fr, Bls12> = file(&l, &m);
    let c = claim_of(&l, &m, &ct).expect("the maker's statement holds");
    assert!(passes(&l, &m, &ct, &c));
    // the job the maker would hand its prover: the public values as a checker derives them, its secret, its five sums
    let d = dims(&l);
    let (rseed, secret) = (commit_r(&m.s.rseed), commit_secret(&m.s));
    let ctx = context_of(&l.context);
    let base = claim_base(&d, &ctx, &digest(&ct), &l.beacon, &rseed, &secret);
    let seed = weights_seed::<Fr, Bls12>(&base, &c.blinds);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, &ct, &w).unwrap();
    let pv = public(&l.q, &l.phi, &d, &ct, &w, pass.y).unwrap();
    let secret_of = |m: &Maker| Secret { small: m.s.small.clone(), rseed: m.s.rseed, salt: m.s.salt, blind: m.s.blind, scalar: m.s.scalar };
    let job = Job { d: d.clone(), ctx, base, seed, beacon: l.beacon, rseed, secret, masked: ct.masked, point: point(&m), zs: pv.zs.clone(), s: secret_of(&m), x: aux(&l.q, &m.coins, &w).unwrap() };
    let bytes = job.to_bytes();
    let back = Job::<Fr>::from_bytes(&bytes).expect("a job's bytes");
    assert_eq!(back.to_bytes(), bytes, "the bytes are the job");
    assert_eq!(back.d, d);
    let out = run(&back, bls::key).expect("the statement holds");
    assert_eq!(out, public_values(&c.inputs, &Stated { aux: c.aux, sums: c.sums }), "what the proof would make public is the claim's");
    assert_eq!(out.len(), 64 + 3 * 32);
    // bytes that are not a job's
    assert!(Job::<Fr>::from_bytes(&bytes[..bytes.len() - 1]).is_none(), "short");
    let mut long = bytes.clone(); long.push(0);
    assert!(Job::<Fr>::from_bytes(&long).is_none(), "long");
    let mut big = bytes.clone();
    for b in big[80..112].iter_mut() { *b = 0xff; }
    assert!(Job::<Fr>::from_bytes(&big).is_none(), "a field element not below the modulus");
    // a job with another secret than the commitment's does not run
    let mut other = Job::<Fr>::from_bytes(&bytes).unwrap();
    other.s.scalar[31] ^= 1;
    assert!(run(&other, bls::key).is_none());
    // a job run for another context is a statement about another stream of r: other public values, other sums
    let mut moved = Job::<Fr>::from_bytes(&bytes).unwrap();
    moved.ctx[0] ^= 1;
    let out2 = run(&moved, bls::key).expect("a statement for the other context");
    assert!(out2[..32] != out[..32] && out2[64..] != out[64..], "the digest of the public values, and the sums");
}

/// r from the seed, the beacon and the context is in range, has `centered_r`'s r_0, and changes with each; and the
/// statement's streamed sum is the sum over the list
#[test]
fn beacon_r_is_in_range_and_follows_both_its_inputs() {
    let mut rng = StdRng::seed_from_u64(2607);
    let (seed, b, ctx): ([u8; 32], [u8; 32], [u8; 32]) = (rng.gen(), rng.gen(), context_of(b"a lock, a maker, a point"));
    // a power of two, the two ranges locks are made under, and the widest
    for g in [1u64 << 40, tacit_taxis::lock::TABLE4.g, tacit_taxis::lock::TABLE4_G112.g, u64::MAX] {
        for n in [1usize, 2, 7, 500, 501] {
            let r = beacon_r(&seed, &b, &ctx, g, n).unwrap();
            assert_eq!(r.len(), n + 1);
            assert!(r[1..].iter().all(|x| (2..=g as u128 + 1).contains(x)));
            // r_0 as the centered sampler has it, for a star in range
            let star = r[0] + r[1..].iter().sum::<u128>() / 2 - (n as u128 * (g as u128 + 1)).div_ceil(2);
            assert!((2..=g as u128 + 1).contains(&star), "n {n}");
            assert_eq!(r, beacon_r(&seed, &b, &ctx, g, n).unwrap(), "the stream is the seed's and the beacon's");
            let sigma = Fr::rand(&mut rng);
            let listed = r.iter().rev().fold(Fr::zero(), |acc, x| acc * sigma + Fr::from(*x));
            assert_eq!(r_sum(&seed, &b, &ctx, g, n, sigma), Some(listed), "the streamed sum, g {g}, n {n}");
        }
        // spread over the whole range: values in its lowest and its highest sixteenth
        let r = beacon_r(&seed, &b, &ctx, g, 2000).unwrap();
        let (low, high) = (2 + g as u128 / 16, 1 + g as u128 - g as u128 / 16);
        assert!(r[1..].iter().any(|x| *x <= low) && r[1..].iter().any(|x| *x >= high), "g {g}");
    }
    assert!(r_sum(&seed, &b, &ctx, 0, 5, Fr::one()).is_none(), "no range");
    let g = 1u64 << 40;
    let n = 500;
    let r = beacon_r(&seed, &b, &ctx, g, n).unwrap();
    // a longer list starts as a shorter one does: the stream does not depend on its length
    assert_eq!(r[1..], beacon_r(&seed, &b, &ctx, g, n + 9).unwrap()[1..=n]);
    let mut b2 = b; b2[31] ^= 1;
    let r2 = beacon_r(&seed, &b2, &ctx, g, n).unwrap();
    assert!(r[1..].iter().zip(&r2[1..]).filter(|(x, y)| x != y).count() > n - 5, "another beacon moves nearly every r");
    let mut s2 = seed; s2[0] ^= 1;
    let r3 = beacon_r(&s2, &b, &ctx, g, n).unwrap();
    assert!(r[1..].iter().zip(&r3[1..]).filter(|(x, y)| x != y).count() > n - 5, "another seed moves nearly every r");
    // and another context: one seed under one beacon gives two shares two streams
    let r4 = beacon_r(&seed, &b, &context_of(b"a lock, a maker, another point"), g, n).unwrap();
    assert!(r[1..].iter().zip(&r4[1..]).filter(|(x, y)| x != y).count() > n - 5, "another context moves nearly every r");
    // whatever the seed, r is spread: the mean is the range's middle within a few percent
    let rz = beacon_r(&[0u8; 32], &b, &ctx, g, n).unwrap();
    let mean = rz[1..].iter().sum::<u128>() as f64 / n as f64;
    assert!((mean / (g as f64 / 2.0) - 1.0).abs() < 0.1, "mean {mean}");
    // a small range is covered, both ends of it
    let small = beacon_r(&seed, &b, &ctx, 4, 400).unwrap();
    for v in 2..=5u128 { assert!(small[1..].contains(&v), "{v}"); }
    assert!(beacon_r(&seed, &b, &ctx, 0, n).is_none(), "no range");
}

/// the pass a proof's program makes over the stream (`fast`: the block's words kept in place, the sum in plain limbs)
/// gives the statement's sum, and its parts are what they stand for: the hash, the multiplication, the addition of an r
#[test]
fn the_programs_pass_over_the_stream_is_the_statements() {
    use ark_ff::PrimeField;
    use sha2::{Digest, Sha256};
    use taxis_filecheck_core::{fast, r_sum_in_limbs};
    let mut rng = StdRng::seed_from_u64(2608);
    let (seed, b, ctx): ([u8; 32], [u8; 32], [u8; 32]) = (rng.gen(), rng.gen(), rng.gen());
    // the sums agree: the two ranges locks are made under, a small one and the widest the pass takes; lists of an even
    // and an odd length, and none
    for g in [tacit_taxis::lock::TABLE4.g, tacit_taxis::lock::TABLE4_G112.g, 4, (1u64 << 62) - 1] {
        for n in [0usize, 1, 2, 3, 4, 5, 100, 101, 2000, 2001] {
            let sigma = Fr::rand(&mut rng);
            let limbs = r_sum_in_limbs(&seed, &b, &ctx, g, n, sigma).expect("the pass applies");
            assert_eq!(Some(limbs), r_sum(&seed, &b, &ctx, g, n, sigma), "g {g}, n {n}");
        }
    }
    for g in [0u64, 1 << 62, u64::MAX] { assert!(r_sum_in_limbs(&seed, &b, &ctx, g, 5, Fr::one()).is_none(), "a range the pass does not take: {g}"); }
    assert!(!fast::applies::<ark_bls12_381::Fq>(4), "a field of six limbs");

    let limbs = |x: Fr| -> [u64; 4] { x.into_bigint().0 };
    let p: [u64; 4] = Fr::MODULUS.0;
    let top = { let mut t = p; fast::sub(&mut t, &[1, 0, 0, 0]); t };
    // a block's words are SHA-256's of the key and the block's number
    let key: [u8; 32] = rng.gen();
    let mut blocks = fast::Blocks::new(&key);
    for m in [0u64, 1, 2, 473_138, u32::MAX as u64, 1 << 32, u64::MAX, 7, 0] {
        let mut h = Sha256::new(); h.update(key); h.update(m.to_be_bytes());
        let d: [u8; 32] = h.finalize().into();
        let want: [u64; 4] = core::array::from_fn(|i| u64::from_be_bytes(d[8 * i..8 * i + 8].try_into().unwrap()));
        assert_eq!(blocks.at(m), want, "block {m}");
    }
    // a value of the stream: 2 + floor(v g / 2^128), against the field's own product of v and g (below 2^192)
    for _ in 0..2000 {
        let (hi, lo): (u64, u64) = (rng.gen(), rng.gen());
        let g = rng.gen::<u64>() >> rng.gen_range(2..62);
        let product = limbs(Fr::from(((hi as u128) << 64) | lo as u128) * Fr::from(g));
        assert_eq!(fast::map(hi, lo, g), 2 + product[2], "v {hi} {lo}, g {g}");
        assert_eq!(product[3], 0);
    }
    assert_eq!(fast::map(u64::MAX, u64::MAX, (1 << 62) - 1), (1 << 62) - 1 + 1, "the top of the widest range");
    assert_eq!(fast::map(0, u64::MAX, u64::MAX >> 2), 2, "the bottom");
    // the multiplication is the field's, at its ends too
    let ends = [[0u64; 4], [1, 0, 0, 0], top];
    for i in 0..300 {
        let (x, y) = if i < 9 { (ends[i / 3], ends[i % 3]) } else { (limbs(Fr::rand(&mut rng)), limbs(Fr::rand(&mut rng))) };
        let of = |v: [u64; 4]| Fr::from_bigint(ark_ff::BigInt(v)).expect("below the modulus");
        let mut z = x;
        fast::op::mulmod(&mut z, &[y[0], y[1], y[2], y[3], p[0], p[1], p[2], p[3]]);
        assert_eq!(z, limbs(of(x) * of(y)), "{x:?} times {y:?}");
    }
    // adding an r: the carry runs up the limbs, and the modulus comes off when the sum reaches it
    let of = |v: [u64; 4]| Fr::from_bigint(ark_ff::BigInt(v)).expect("below the modulus");
    let mut cases = vec![
        ([u64::MAX, 0, 0, 0], 1u64), ([u64::MAX, u64::MAX, 0, 0], 1), ([u64::MAX, u64::MAX, u64::MAX, 0], 7), ([u64::MAX - 5, u64::MAX, u64::MAX, 1], 6),
        (top, 1), (top, 5), (top, (1 << 62) + 1), ([0; 4], 2), ([p[0], p[1], p[2], p[3] - 1], u64::MAX >> 2),
        ([p[0] - 3, p[1], p[2], p[3]], 2), ([p[0] - 3, p[1], p[2], p[3]], 3), ([p[0] - 3, p[1], p[2], p[3]], 4),
    ];
    for _ in 0..300 { cases.push((limbs(Fr::rand(&mut rng)), rng.gen::<u64>() >> 2)); }
    for (acc, r) in cases {
        let mut z = acc;
        fast::add_small(&mut z, r, &p);
        assert_eq!(z, limbs(of(acc) + Fr::from(r)), "{acc:?} plus {r}");
        assert!(fast::lt(&z, &p));
    }
}

/// Points of BLS12-381's two curves off their groups: any point of each curve, a point of order 3 on G1's and one of
/// order 13 on G2's. The curves' orders are h1 r and h2 r; a point times (order / prime) is of that prime's order or
/// zero.
fn off_their_groups() -> (ark_bls12_381::G1Projective, ark_bls12_381::G2Projective, ark_bls12_381::G1Projective, ark_bls12_381::G2Projective) {
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::PrimeField;
    use num_bigint::{BigInt, BigUint};
    use tacit_taxis::filepass::in_group;
    let z = BigInt::from(-0xd201000000010000i128);
    let r = (z.pow(4) - z.pow(2) + 1u32).to_biguint().unwrap();
    assert_eq!(r, BigUint::from(Fr::MODULUS));
    let h1 = ((&z - 1u32).pow(2) / 3u32).to_biguint().unwrap();
    let h2 = ((z.pow(8) - 4u32 * z.pow(7) + 5u32 * z.pow(6) - 4u32 * z.pow(4) + 6u32 * z.pow(3) - 4u32 * z.pow(2) - 4u32 * &z + 13u32) / 9u32).to_biguint().unwrap();
    let on1 = |x: u64| ark_bls12_381::G1Affine::get_point_from_x_unchecked(ark_bls12_381::Fq::from(x), false);
    let on2 = |x: u64| ark_bls12_381::G2Affine::get_point_from_x_unchecked(ark_bls12_381::Fq2::new(ark_bls12_381::Fq::from(x), ark_bls12_381::Fq::from(1u64)), false);
    // (a product by doubling and adding alone: the library's own takes a G1 point's scalar modulo r)
    fn times<G: CurveGroup>(p: G, k: &BigUint) -> G {
        let mut acc = G::zero();
        for i in (0..k.bits()).rev() { acc.double_in_place(); if k.bit(i) { acc += p; } }
        acc
    }
    let any1 = (1u64..200).find_map(on1).expect("a point of the curve").into_group();
    let any2 = (1u64..200).find_map(on2).expect("a point of the curve").into_group();
    assert!(times(any1, &(&h1 * &r)).is_zero() && times(any2, &(&h2 * &r)).is_zero(), "the curves' orders");
    assert!(!times(any1, &r).is_zero() && !times(any2, &r).is_zero() && !in_group(&any1) && !in_group(&any2), "points of the curves, off their groups");
    // 3 divides h1 once; 13 divides h2 twice, and the points of 13-power order may all be of order 13
    let three = (1u64..200).filter_map(on1).map(|p| times(p.into_group(), &(&h1 * &r / 3u32))).find(|t| !t.is_zero()).expect("a point with a part of order 3");
    let thirteen = (1u64..200).filter_map(on2).map(|p| times(p.into_group(), &(&h2 * &r / 169u32))).find(|t| !t.is_zero())
        .map(|t| { let u = times(t, &BigUint::from(13u32)); if u.is_zero() { t } else { u } }).expect("a point with a part of order 13");
    assert!(times(three, &BigUint::from(3u32)).is_zero() && times(thirteen, &BigUint::from(13u32)).is_zero(), "of order 3 and of order 13");
    assert!(!in_group(&three) && !in_group(&thirteen));
    // the library's faster test agrees on these
    assert!(!three.into_affine().is_in_correct_subgroup_assuming_on_curve() && !thirteen.into_affine().is_in_correct_subgroup_assuming_on_curve());
    assert!(!any1.into_affine().is_in_correct_subgroup_assuming_on_curve() && !any2.into_affine().is_in_correct_subgroup_assuming_on_curve());
    (any1, any2, three, thirteen)
}

/// a small lock's file as it is written, the hash of its bytes, and the maker's claim for that hash from its coins alone
fn written(l: &Lock, m: &Maker, ct: &Ciphertext<Fr, Bls12>) -> (tacit_taxis::file::Header, Vec<u8>, [u8; 32], Option<Claim<Fr, Bls12>>) {
    use sha2::{Digest, Sha256};
    let h = tacit_taxis::file::Header {
        unknowns: l.q.n, n: l.ext.n, k1: l.grid.k1, k2: l.grid.k2, jq: l.grid.jq, jr: l.grid.jr, k: 1, d_r: 1, g: l.g, seed: [7; 32], public: [Fr::zero(); 5],
    };
    let mut bytes = Vec::new();
    tacit_taxis::file::write(&mut bytes, &h, ct).expect("a vector takes every write");
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    let c = claim_for(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &hash, &ct.masked, &point(m), &m.coins, &m.s);
    (h, bytes, hash, c)
}

/// A file as it is written passes by one read of its bytes (`filepass`): the pass takes from the bytes what the check
/// takes from the file in memory, the maker's claim needs no pass, and a file that is not the hash's, the header's, the
/// sizes', the curve's or the groups', or that differs from the encryption, does not pass.
#[test]
fn a_file_as_written_passes_by_one_read_of_its_bytes() {
    use ark_ec::{pairing::PairingOutput, AffineRepr, CurveGroup};
    use tacit_taxis::filepass::{check_file, claim_file, in_group, pass, Together};
    use tacit_taxis::pairing::{G1, G2, GT};
    let mut rng = StdRng::seed_from_u64(2609);
    let l = lock(&mut rng, 4, 1, 2, 2, 1, 64);
    let m = maker(&mut rng, &l);
    let ct: Ciphertext<Fr, Bls12> = file(&l, &m);
    let (h, bytes, hash, c) = written(&l, &m, &ct);
    let c = c.expect("the maker's statement holds");
    let rseed = commit_r(&m.s.rseed);
    let run = |h: &tacit_taxis::file::Header, bytes: &[u8], hash: &[u8; 32], c: &Claim<Fr, Bls12>, rng: &mut StdRng| {
        check_file(&l.q, &l.ext, &l.grid, &l.phi, h, &l.context, &l.beacon, &rseed, hash, &mut &bytes[..], &point(&m), c, rng).expect("a slice reads")
    };
    assert!(run(&h, &bytes, &hash, &c, &mut rng), "the honest file");
    assert_eq!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &tacit_taxis::file::read(&mut &bytes[..]).expect("reads").1, &l.w).expect("opens").0, m.s.scalar);

    // the pass takes from the bytes what `combination` takes from the file in memory, under the same weights
    let d = dims(&l);
    let weights = |hash: &[u8; 32], c: &Claim<Fr, Bls12>| Weights::derive(&weights_seed::<Fr, Bls12>(&claim_base(&d, &context_of(&l.context), hash, &l.beacon, &rseed, &c.secret), &c.blinds), &d);
    let w = weights(&hash, &c);
    let t = pass(&mut &bytes[..], &h, &d, &w, &mut rng).expect("the file reads");
    let want = combination(&d, &ct, &w).expect("the file has its shape");
    assert!(t.t1 == want.t1 && t.t2 == want.t2 && t.y == want.y, "the sums");
    assert!(t.in_group && t.hash == hash);
    assert!(t.quo == ct.quo && t.cell_quo == ct.bquo[CELL.0][CELL.1] && t.cell_rem == ct.brem[CELL.0][CELL.1][0] && t.akappa == ct.akappa && t.masked == ct.masked);
    // the claim from the coins alone is the claim made with a pass, for the same digest
    let (with_pass, alone) = (
        claim_of(&l, &m, &ct).expect("the maker's statement holds"),
        claim_for::<Fr, Bls12>(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &digest(&ct), &ct.masked, &point(&m), &m.coins, &m.s).expect("holds"),
    );
    assert!(with_pass.secret == alone.secret && with_pass.blinds == alone.blinds && with_pass.aux == alone.aux && with_pass.sums == alone.sums && with_pass.inputs == alone.inputs);

    // the maker's side for the file as written gives that claim out, and nothing for a file that would not pass with
    // it: bytes that are not the file's, another beacon than its coins' stream, another context
    let own = |bytes: &[u8], beacon: &[u8; 32], context: &[u8], rng: &mut StdRng| {
        claim_file(&l.q, &l.ext, &l.grid, &l.phi, &h, context, beacon, &hash, &ct.masked, &mut &bytes[..], &point(&m), &m.coins, &m.s, rng).expect("a slice reads")
    };
    let mine = own(&bytes, &l.beacon, &l.context, &mut rng).expect("the maker's own file passes");
    assert!(mine.secret == c.secret && mine.blinds == c.blinds && mine.aux == c.aux && mine.sums == c.sums && mine.inputs == c.inputs, "the claim from the coins alone");
    let mut flipped = bytes.clone(); flipped[bytes.len() / 2] ^= 1;
    assert!(own(&flipped, &l.beacon, &l.context, &mut rng).is_none(), "bytes a fault changed");
    assert!(own(&bytes, &[9u8; 32], &l.context, &mut rng).is_none(), "another beacon");
    assert!(own(&bytes, &l.beacon, b"another context", &mut rng).is_none(), "another context");

    // not the hash's: the hash a bit off, a byte of the file changed, a byte more, a byte less
    let mut other = hash; other[5] ^= 1;
    assert!(!run(&h, &bytes, &other, &c, &mut rng), "another hash");
    // a claim made for a hash that is not the bytes': everything in it agrees with that hash, and the weights it gives
    // are not ones the file was fixed before. Only holding the bytes read to the hash refuses it.
    let for_other = claim_for::<Fr, Bls12>(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &other, &ct.masked, &point(&m), &m.coins, &m.s).expect("the statement is about the coins, not the file");
    assert!(!run(&h, &bytes, &other, &for_other, &mut rng), "a claim for another hash than the bytes'");
    for at in [9usize, bytes.len() / 3, bytes.len() / 2, bytes.len() - 40, bytes.len() - 1] {
        let mut b = bytes.clone(); b[at] ^= 4;
        assert!(!run(&h, &b, &hash, &c, &mut rng), "byte {at} changed");
    }
    let mut more = bytes.clone(); more.push(0);
    assert!(!run(&h, &more, &hash, &c, &mut rng), "a byte after the end");
    assert!(!run(&h, &bytes[..bytes.len() - 1], &hash, &c, &mut rng), "a byte short");
    // not the lock's header
    let mut h2 = h.clone(); h2.seed[0] ^= 1;
    assert!(!run(&h2, &bytes, &hash, &c, &mut rng), "another header");

    // a file that differs from the encryption in one element, with its own hash and the maker's claim for it
    let (g1, g2) = (<G1 as Encoding<Fr>>::enc(Fr::one()), <G2 as Encoding<Fr>>::enc(Fr::one()));
    let refused = |t: &Ciphertext<Fr, Bls12>, what: &str, rng: &mut StdRng| {
        let (h, bytes, hash, c) = written(&l, &m, t);
        assert!(!run(&h, &bytes, &hash, &c.expect("the statement is about the coins, not the file"), rng), "{what}");
    };
    let mut x = file::<Bls12>(&l, &m); x.f[0][2][1] = x.f[0][2][1].add(g1);
    refused(&x, "an f element", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.rem[1].1 = x.rem[1].1.add(g1);
    refused(&x, "a remainder power", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.ah[4][1][0] = x.ah[4][1][0].add(g2);
    refused(&x, "an ah element", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.abrem[0][3][0] = x.abrem[0][3][0].add(g2);
    refused(&x, "a remainder base's alpha-copy", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.btie[5].2[1] = x.btie[5].2[1].add(g2);
    refused(&x, "a tie base", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.masked[3] ^= 1;
    let (hx, bx, hashx, cx) = written(&l, &m, &x);
    assert!(cx.is_none() || !run(&hx, &bx, &hashx, &cx.unwrap(), &mut rng), "the masked scalar");

    // points of the curve off their group
    let (any1, any2, three, thirteen) = off_their_groups();
    assert!(in_group(&ct.ycol[0].0) && in_group(&ct.h[0][0][0].0) && in_group(&ark_bls12_381::G1Projective::zero()));
    // a file with one such part reads as a lock file does (any point of the curve), and the pass finds it
    let off = |t: &Ciphertext<Fr, Bls12>, what: &str, rng: &mut StdRng| {
        let (h, bytes, hash, c) = written(&l, &m, t);
        let c = c.expect("the statement is about the coins, not the file");
        assert!(tacit_taxis::file::read(&mut &bytes[..]).is_ok(), "{what}: a lock file to its reader");
        let taken = pass(&mut &bytes[..], &h, &d, &weights(&hash, &c), rng).expect("points of the curve");
        assert!(!taken.in_group, "{what}: the test together");
        assert!(!run(&h, &bytes, &hash, &c, rng), "{what}");
    };
    let mut x = file::<Bls12>(&l, &m); x.f[0][3][0] = G1(x.f[0][3][0].0 + three);
    off(&x, "an f element with a part of order 3", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.ycol[1] = G1(x.ycol[1].0 + any1);
    off(&x, "a mask with a part of the cofactor's group", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.quo[0] = G1(three);
    off(&x, "a quotient power of order 3", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.h[2][4][1] = G2(x.h[2][4][1].0 + thirteen);
    off(&x, "an h element with a part of order 13", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.bquo[0][1][0] = G2(x.bquo[0][1][0].0 + thirteen);
    off(&x, "the pins' quotient base with a part of order 13", &mut rng);
    let mut x = file::<Bls12>(&l, &m); x.abtie[2].2[0] = G2(x.abtie[2].2[0].0 + any2);
    off(&x, "a tie base with a part of the cofactor's group", &mut rng);
    // the copy of the key off the target group (its negative in the field, of twice the order) is refused as it is read
    let mut x = file::<Bls12>(&l, &m); x.akappa = GT(PairingOutput(-x.akappa.0 .0));
    let (hx, bx, hashx, cx) = written(&l, &m, &x);
    let cx = cx.expect("the statement is about the coins, not the file");
    assert!(pass(&mut &bx[..], &hx, &d, &weights(&hashx, &cx), &mut rng).is_err() && !run(&hx, &bx, &hashx, &cx, &mut rng), "the copy of the key off its group");

    // the test together on its own: points of the group hold, and one point off it among them does not
    let good: Vec<ark_bls12_381::G1Affine> = ct.ycol.iter().chain(&ct.quo).map(|p| p.0.into_affine()).collect();
    let mut t = Together::<ark_bls12_381::G1Projective>::new();
    t.take(&good, &mut rng);
    assert!(t.holds());
    let mut t2 = Together::<ark_bls12_381::G1Projective>::new();
    t2.take(&good, &mut rng); t2.take(&[(good[0].into_group() + three).into_affine()], &mut rng); t2.take(&good, &mut rng);
    assert!(!t2.holds());
    t.merge(&t2);
    assert!(!t.holds(), "merged with a part that does not hold");
}

/// A maker's own claim (`claim`) is given only for what a checker will take: its coins are its secret's and the
/// stream's, and the file passes under this beacon, context, system and forms. For each case here a maker that did not
/// test itself (`claim_with`) gives a claim out, which no checker takes and which hands a reader a value in no file.
#[test]
fn a_makers_own_claim_is_given_only_for_a_file_that_passes() {
    let mut rng = StdRng::seed_from_u64(2613);
    let l = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    let m = maker(&mut rng, &l);
    let ct: MockFile = file(&l, &m);
    let own = |q: &Qap<Fr>, phi: &Vec<Vec<Fr>>, context: &[u8], beacon: &[u8; 32], ct: &MockFile, coins: &Coins<Fr>| {
        claim(q, &l.ext, &l.grid, phi, l.g, context, beacon, ct, &point(&m), coins, &m.s)
    };
    let untested = |q: &Qap<Fr>, phi: &Vec<Vec<Fr>>, context: &[u8], beacon: &[u8; 32], ct: &MockFile, coins: &Coins<Fr>| {
        claim_with(q, &l.ext, &l.grid, phi, l.g, context, beacon, ct, &point(&m), &m.s, |w, _| aux(q, coins, w))
    };
    let c = own(&l.q, &l.phi, &l.context, &l.beacon, &ct, &m.coins).expect("the honest maker's claim");
    assert!(passes(&l, &m, &ct, &c));
    let raw = untested(&l.q, &l.phi, &l.context, &l.beacon, &ct, &m.coins).unwrap();
    assert!(c.secret == raw.secret && c.blinds == raw.blinds && c.aux == raw.aux && c.sums == raw.sums && c.inputs == raw.inputs, "the claim is the same with the test and without");
    assert!(fits(&dims(&l), &l.context, &l.beacon, &m.coins, &m.s));

    // another beacon than the one its r came from, and another context (the stream is keyed by both)
    assert!(!fits(&dims(&l), &l.context, &[9u8; 32], &m.coins, &m.s) && !fits(&dims(&l), b"another context", &l.beacon, &m.coins, &m.s));
    assert!(own(&l.q, &l.phi, &l.context, &[9u8; 32], &ct, &m.coins).is_none(), "another beacon");
    assert!(own(&l.q, &l.phi, b"another context", &l.beacon, &ct, &m.coins).is_none(), "another context");
    assert!(untested(&l.q, &l.phi, &l.context, &[9u8; 32], &ct, &m.coins).is_some() && untested(&l.q, &l.phi, b"another context", &l.beacon, &ct, &m.coins).is_some());
    // other forms than the file's, another system of the same sizes
    let phi2 = forms::<Fr, _>(&mut rng, l.q.n + 1, l.ext.n);
    assert!(own(&l.q, &phi2, &l.context, &l.beacon, &ct, &m.coins).is_none(), "other forms");
    assert!(untested(&l.q, &phi2, &l.context, &l.beacon, &ct, &m.coins).is_some());
    let l2 = lock(&mut rng, 8, 2, 2, 3, 2, 256);
    assert_eq!(dims(&l2), dims(&l), "a lock of the same sizes");
    assert!(own(&l2.q, &l.phi, &l.context, &l.beacon, &ct, &m.coins).is_none(), "another system");
    assert!(untested(&l2.q, &l.phi, &l.context, &l.beacon, &ct, &m.coins).is_some());
    // a file that is not the coins' encryption
    let mut bad: MockFile = file(&l, &m);
    bad.f[0][1][0] = bad.f[0][1][0].add(Mock(Fr::one()));
    assert!(own(&l.q, &l.phi, &l.context, &l.beacon, &bad, &m.coins).is_none(), "a file that is not the coins'");
    assert!(untested(&l.q, &l.phi, &l.context, &l.beacon, &bad, &m.coins).is_some());
    // coins that are not the secret's, and r that is not the stream's
    let m2 = maker(&mut rng, &l);
    assert!(!fits(&dims(&l), &l.context, &l.beacon, &m2.coins, &m.s));
    assert!(own(&l.q, &l.phi, &l.context, &l.beacon, &ct, &m2.coins).is_none(), "another maker's coins");
    let mut m3 = maker(&mut rng, &l);
    let top = l.g as u128 + 1;
    m3.coins.r[1] = if m3.coins.r[1] == top { top - 1 } else { m3.coins.r[1] + 1 };
    let ct3: MockFile = file(&l, &m3);
    assert!(!fits(&dims(&l), &l.context, &l.beacon, &m3.coins, &m3.s));
    assert!(claim(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &ct3, &point(&m3), &m3.coins, &m3.s).is_none(), "an r that is not the stream's");
    // and the claim from the coins alone (`claim_for`) holds the coins to the secret and the stream as well
    let alone = |beacon: &[u8; 32], coins: &Coins<Fr>| claim_for::<Fr, MockPairing>(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, beacon, &digest(&ct), &ct.masked, &point(&m), coins, &m.s);
    assert!(alone(&l.beacon, &m.coins).is_some_and(|a| a.sums == c.sums && a.inputs == c.inputs));
    assert!(alone(&[9u8; 32], &m.coins).is_none() && alone(&l.beacon, &m2.coins).is_none());
}

/// Why a checker holds every point to its group as it reads a file. A point with a part of small order (here 13, on
/// G2's curve) is hidden from the sums whenever its weight is a multiple of that order: one weight in 13, and a maker
/// tries salts until it is. Every equation of the check then holds on the file as written, the file does not open to
/// the scalar, and what refuses it is the test of the points' groups alone.
#[test]
fn a_part_of_small_order_is_hidden_from_the_sums_by_a_salt_the_maker_finds_and_the_group_test_refuses_it() {
    use tacit_taxis::filepass::{check_file, pass};
    use tacit_taxis::pairing::G2;
    /// for the file as written and the maker's claim for it: whether the check's equations hold, and whether every
    /// point is in its group
    fn equations(l: &Lock, m: &Maker, x: &Ciphertext<Fr, Bls12>, rng: &mut StdRng) -> (bool, bool) {
        let (h, bytes, hash, c) = written(l, m, x);
        let c = c.expect("the statement is about the coins, not the file");
        let (d, ctx, rseed) = (dims(l), context_of(&l.context), commit_r(&m.s.rseed));
        let base = claim_base(&d, &ctx, &hash, &l.beacon, &rseed, &c.secret);
        let seed = weights_seed::<Fr, Bls12>(&base, &c.blinds);
        let w = Weights::derive(&seed, &d);
        let t = pass(&mut &bytes[..], &h, &d, &w, rng).expect("points of the curve");
        let pv = public_of::<Fr, Bls12>(&l.q, &l.phi, &d, &w, t.y, &t.quo, &t.cell_quo, t.cell_rem).expect("the cell");
        let holds = t.hash == hash && holds(&d, &ctx, &base, &seed, &l.beacon, &rseed, &point(m), &pv, t.t1, t.t2, t.akappa, &t.masked, &c);
        assert_eq!(holds && t.in_group, check_file(&l.q, &l.ext, &l.grid, &l.phi, &h, &l.context, &l.beacon, &rseed, &hash, &mut &bytes[..], &point(m), &c, rng).expect("a slice reads"), "the two are the check");
        (holds, t.in_group)
    }
    let mut rng = StdRng::seed_from_u64(2614);
    let l = lock(&mut rng, 4, 1, 2, 2, 1, 64);
    let mut m = maker(&mut rng, &l);
    let (_, _, _, thirteen) = off_their_groups();
    let honest: Ciphertext<Fr, Bls12> = file(&l, &m);
    assert_eq!(equations(&l, &m, &honest, &mut rng), (true, true));
    assert_eq!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &honest, &l.w).expect("opens").0, m.s.scalar);
    // the part goes on an element the opener reads for every witness: the unknown 0 is always set
    assert!(l.w[0]);
    let mut x: Ciphertext<Fr, Bls12> = file(&l, &m);
    x.h[2][0][1] = G2(x.h[2][0][1].0 + thirteen);
    let (mut hidden, mut shown) = (0, 0);
    for _ in 0..400 {
        m.s.salt = rng.gen();
        let (holds, in_group) = equations(&l, &m, &x, &mut rng);
        assert!(!in_group, "the test of the groups finds the part whatever the salt");
        if holds { hidden += 1; } else { shown += 1; }
        if hidden > 0 && shown > 0 { break; }
    }
    assert!(hidden > 0, "a salt in 13 hides the part from the sums: every equation holds");
    assert!(shown > 0, "and the other salts show it");
    assert!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &x, &l.w).map_or(true, |(s, _)| s != m.s.scalar), "the file does not open to the scalar");
}

/// the same over BLS12-381: real points and pairings, a small lock
#[test]
fn the_check_holds_over_bls12_381() {
    let mut rng = StdRng::seed_from_u64(2608);
    let l = lock(&mut rng, 4, 1, 2, 2, 1, 64);
    let m = maker(&mut rng, &l);
    let ct: Ciphertext<Fr, Bls12> = file(&l, &m);
    let c = claim_of(&l, &m, &ct).expect("the maker's statement holds");
    assert!(passes(&l, &m, &ct, &c));
    assert_eq!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &ct, &l.w).expect("opens").0, m.s.scalar);
    use tacit_taxis::pairing::{G1, G2};
    let (g1, g2) = (<G1 as Encoding<Fr>>::enc(Fr::one()), <G2 as Encoding<Fr>>::enc(Fr::one()));
    let refused = |t: &Ciphertext<Fr, Bls12>, what: &str| {
        assert!(!passes(&l, &m, t, &c), "{what}: the honest file's claim");
        if let Some(c2) = claim_of(&l, &m, t) { assert!(!passes(&l, &m, t, &c2), "{what}: a fresh claim"); }
    };
    let mut t = file::<Bls12>(&l, &m); t.f[0][2][1] = t.f[0][2][1].add(g1);
    refused(&t, "an f element");
    let mut t = file::<Bls12>(&l, &m); t.ah[4][1][0] = t.ah[4][1][0].add(g2);
    refused(&t, "an ah element");
    let mut t = file::<Bls12>(&l, &m); t.btie[5].2[1] = t.btie[5].2[1].add(g2);
    refused(&t, "a tie base");
    let mut t = file::<Bls12>(&l, &m); t.ycol[0] = t.ycol[0].add(g1);
    refused(&t, "a mask");
    let mut t = file::<Bls12>(&l, &m); t.quo[1] = t.quo[1].add(g1);
    refused(&t, "a quotient power");
    let mut t = file::<Bls12>(&l, &m); t.bquo[0][1][0] = t.bquo[0][1][0].add(g2);
    refused(&t, "the pins' quotient base");
    let mut t = file::<Bls12>(&l, &m); t.brem[0][1][0] = t.brem[0][1][0].add(g2);
    refused(&t, "the pins' remainder base");
}
