//! Attempts to make `filecheck::check` pass on a file that is not the encryption, with the exponents in the clear
//! (`Mock`). From the independent review of the module (2026-12-25), which wrote them against an earlier state of it;
//! here they follow the module as it is. A test named `gap_` covers a case the module's own tests did not reach then,
//! one named `model_` shows what the proof has to fix; the others are attacks that fail.
use ark_ff::{Field, One, UniformRand, Zero};
use rand::{rngs::StdRng, Rng, SeedableRng};
use tacit_taxis::ext::Ext;
use tacit_taxis::filecheck::*;
use tacit_taxis::grid::{decrypt, encrypt, key_of, sample, Ciphertext, Coins, Grid, LegKind};
use tacit_taxis::group::{Encoding, Mock};
use tacit_taxis::opening::Qap;
use tacit_taxis::pairing::MockPairing;
use tacit_taxis::system::{dot, Constraint, System};
use tacit_taxis::weights2::forms;

type Fr = ark_bls12_381::Fr;
type MockFile = Ciphertext<Fr, MockPairing>;
type MockClaim = Claim<Fr, MockPairing>;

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

struct Lock { q: Qap<Fr>, ext: Ext<Fr>, grid: Grid, phi: Vec<Vec<Fr>>, g: u64, w: Vec<bool>, beacon: [u8; 32], context: Vec<u8> }

fn lock_of(rng: &mut StdRng, n: usize, k1: usize, k2: usize, jq: usize, jr: usize, g: u64, cosets: bool) -> Lock {
    let ext = Ext::new(n, Fr::from(5u64));
    let (s, w) = if cosets { planted(rng, 9, 4, 4) } else { planted(rng, 9, 3, 1) };
    let q = if cosets { Qap::setup_cosets(&s) } else { Qap::setup(&s) };
    let phi = forms::<Fr, _>(rng, s.n + 1, n);
    Lock { q, ext, grid: Grid::new(n, k1, k2).chunks(jq, jr), phi, g, w, beacon: rng.gen(), context: b"a lock, a maker, a point".to_vec() }
}
fn lock(rng: &mut StdRng) -> Lock { lock_of(rng, 8, 2, 2, 3, 2, 256, true) }
fn dims(l: &Lock) -> Dims<Fr> { dims_of(&l.q, &l.ext, &l.grid, l.g) }
fn ctx(l: &Lock) -> [u8; 32] { context_of(&l.context) }

struct Maker { coins: Coins<Fr>, s: Secret<Fr> }

fn maker(rng: &mut StdRng, l: &Lock) -> Maker {
    let rseed: [u8; 32] = rng.gen();
    let mut coins = sample(rng, &l.q, &l.ext, &l.grid, l.g);
    coins.r = beacon_r(&rseed, &l.beacon, &ctx(l), l.g, l.q.n).unwrap();
    let scalar = loop { let x: [u8; 32] = rng.gen(); if point_of(&x).is_some() { break x; } };
    Maker { s: Secret { small: small_of(&coins), rseed, salt: rng.gen(), blind: rng.gen(), scalar }, coins }
}
fn point(m: &Maker) -> [u8; 33] { point_of(&m.s.scalar).unwrap() }
fn file(l: &Lock, m: &Maker) -> MockFile { encrypt(&l.q, &l.ext, &l.grid, &l.phi, l.g, &m.coins, m.s.scalar) }
/// a claim from the coins' own sums with no test of the maker's own (the maker's own `claim` gives none for a file
/// that does not pass)
fn claim_of(l: &Lock, m: &Maker, ct: &MockFile) -> Option<MockClaim> {
    claim_with(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, ct, &point(m), &m.s, |w, _| aux(&l.q, &m.coins, w))
}
fn passes(l: &Lock, m: &Maker, ct: &MockFile, c: &MockClaim) -> bool {
    check(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &commit_r(&m.s.rseed), ct, &point(m), c)
}
fn mock_key(kappa: Fr) -> [u8; 32] { key_of::<Fr, Mock<Fr>>(&Mock(kappa)) }

/// the five sums a file pins, read back off the file by a maker who knows its coins (as in the module's tests)
fn fitted(l: &Lock, m: &Maker, pv: &Public<Fr, MockPairing>) -> Option<Aux<Fr>> {
    let c = &m.s.small;
    let gamma = cell_gamma(&dims(l), c)?;
    let (zt, z0t) = (pv.pz.0 * c.zeta * gamma.inverse()?, pv.p0.0 * c.zeta1 * gamma.inverse()?);
    let gz = (gamma * zt).inverse()?;
    Some(Aux { ys: pv.y.0 * c.zeta2.inverse()?, as_: pv.ga.0 * gz, bs: pv.gb.0 * gz, zt, z0t })
}
fn claim_fitted(l: &Lock, m: &Maker, ct: &MockFile) -> Option<MockClaim> {
    claim_with(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, ct, &point(m), &m.s, |_, pv| fitted(l, m, pv))
}

/// `check`, one answer a part: the proof's public values, then the equations in G1, G2 and GT
fn parts(l: &Lock, rseed: &[u8; 32], ct: &MockFile, point: &[u8; 33], claim: &MockClaim) -> Option<[bool; 4]> {
    let d = dims(l);
    let base = claim_base(&d, &ctx(l), &digest(ct), &l.beacon, rseed, &claim.secret);
    let seed = weights_seed::<Fr, MockPairing>(&base, &claim.blinds);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, ct, &w)?;
    let pv = public(&l.q, &l.phi, &d, ct, &w, pass.y)?;
    let mu = Fold::<Fr>::derive(&seed, &claim.aux);
    let out = [
        claim.inputs == inputs(&d, &ctx(l), &base, &seed, &l.beacon, rseed, &claim.secret, &ct.masked, point, &pv.zs),
        pass.t1.add(pv.y.mul(mu.y)).add(claim.blinds.0) == Mock(claim.sums[0]),
        pass.t2.add(pv.pz.mul(mu.pz)).add(pv.p0.mul(mu.p0)).add(claim.blinds.1) == Mock(claim.sums[1]),
        pv.ga.mul(mu.a).add(pv.gb.mul(mu.b)).add(pv.gl.mul(mu.l)).add(ct.akappa.mul(mu.k)).add(claim.blinds.2) == Mock(claim.sums[2]),
    ];
    assert_eq!(out.iter().all(|b| *b), check(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, rseed, ct, point, claim), "`parts` is `check`");
    Some(out)
}
fn parts_of(l: &Lock, m: &Maker, ct: &MockFile, c: &MockClaim) -> [bool; 4] { parts(l, &commit_r(&m.s.rseed), ct, &point(m), c).expect("a file with its shape") }

/// A claim made the way a proof would let a cheating maker make it: the elements it publishes for its blinds are
/// `published(the true blinds)`, the statement runs on the weights those give, with the five sums `x_of` chooses once the
/// weights are known, and with the key function `key`.
fn claim_free(
    l: &Lock, m: &Maker, ct: &MockFile,
    published: impl FnOnce([Fr; 3]) -> [Fr; 3],
    x_of: impl FnOnce(&Dims<Fr>, &Weights<Fr>, &Pass<Fr, MockPairing>, &Public<Fr, MockPairing>) -> Option<Aux<Fr>>,
    key: impl FnOnce(Fr) -> [u8; 32],
) -> Option<MockClaim> {
    let d = dims(l);
    let (rseed, secret) = (commit_r(&m.s.rseed), commit_secret(&m.s));
    let base = claim_base(&d, &ctx(l), &digest(ct), &l.beacon, &rseed, &secret);
    let [p1, p2, pt] = published(blinds::<Fr>(&m.s.blind, &base));
    let elements = (Mock(p1), Mock(p2), Mock(pt));
    let seed = weights_seed::<Fr, MockPairing>(&base, &elements);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, ct, &w)?;
    let pv = public(&l.q, &l.phi, &d, ct, &w, pass.y)?;
    let x = x_of(&d, &w, &pass, &pv)?;
    let out = statement(&d, &ctx(l), &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(m), &pv.zs, &m.s, &x, key)?;
    Some(Claim { secret, blinds: elements, aux: out.aux, sums: out.sums, inputs: inputs(&d, &ctx(l), &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(m), &pv.zs) })
}

/// The strongest maker the two sums alone would face: it reads ys, Z(tau) and Z0(tau) off the file (so the three pins
/// beside the sums hold) and SOLVES the two it has left, the columns' sums, so that T1 = [t1] and T2 = [t2] whatever the
/// file holds. t1 is affine in the first and t2 in the second.
fn solved(l: &Lock, m: &Maker, d: &Dims<Fr>, w: &Weights<Fr>, pass: &Pass<Fr, MockPairing>, pv: &Public<Fr, MockPairing>, off: (Fr, Fr)) -> Option<Aux<Fr>> {
    let mut x = fitted(l, m, pv)?;
    let rs = r_sum(&m.s.rseed, &l.beacon, &ctx(l), l.g, l.q.n, w.sigma)?;
    let t = |x: &Aux<Fr>| sums(d, w, &pv.zs, &m.s.small, x, rs).expect("coins that fit");
    let with = |x: &Aux<Fr>, set: &dyn Fn(&mut Aux<Fr>)| { let mut y = x.clone(); set(&mut y); y };
    let (a0, a1) = (t(&with(&x, &|y| y.as_ = Fr::zero())).0, t(&with(&x, &|y| y.as_ = Fr::one())).0);
    x.as_ = (pass.t1.0 + off.0 - a0) * (a1 - a0).inverse()?;
    let (b0, b1) = (t(&with(&x, &|y| y.bs = Fr::zero())).1, t(&with(&x, &|y| y.bs = Fr::one())).1);
    x.bs = (pass.t2.0 + off.1 - b0) * (b1 - b0).inverse()?;
    Some(x)
}

/// garbage in many elements that no pin reads, in both groups and in the alpha-copies independently
fn spoil(rng: &mut StdRng, ct: &mut MockFile) {
    let n1 = ct.ycol.len();
    for _ in 0..12 {
        let (k1, i, e) = (rng.gen_range(0..ct.f.len()), rng.gen_range(0..n1), rng.gen_range(0..2));
        ct.f[k1][i][e] = Mock(Fr::rand(rng));
        let (leg, j, e) = (rng.gen_range(0..ct.h.len()), rng.gen_range(0..n1), rng.gen_range(0..2));
        ct.h[leg][j][e] = Mock(Fr::rand(rng));
        let (leg, j, e) = (rng.gen_range(0..ct.h.len()), rng.gen_range(0..n1), rng.gen_range(0..2));
        ct.ah[leg][j][e] = Mock(Fr::rand(rng));
    }
    ct.s[2] = Mock(Fr::rand(rng));
    ct.as_[0] = Mock(Fr::rand(rng));
    ct.btie[3].2[1] = Mock(Fr::rand(rng));
    ct.abtie[6].2[0] = Mock(Fr::rand(rng));
    ct.rem[1].1 = Mock(Fr::rand(rng));
    ct.bquo[1][3][1] = Mock(Fr::rand(rng));
    ct.abrem[1][4][0] = Mock(Fr::rand(rng));
}

/// Attack 1. For ANY garbage in the file the maker can make the G1 and the G2 equation hold, by solving two of the five
/// sums it hands its statement once it knows the weights. What refuses the file is the GT equation alone: the two
/// pass-throughs that hold those sums to the file's quotient powers, under fold weights the maker cannot know when it
/// picks them. (So the pins on A_sigma and B_sigma carry the whole check; this is the adversary the module's tests do
/// not run: their `fitted` maker never solves.)
#[test]
fn solved_sums_take_any_file_through_g1_and_g2_and_the_gt_equation_refuses_it() {
    let mut rng = StdRng::seed_from_u64(771);
    for cosets in [true, false] {
        let l = lock_of(&mut rng, 8, 2, 2, 3, 2, 256, cosets);
        let m = maker(&mut rng, &l);
        let good = file(&l, &m);
        // on the honest file the solved sums are the coins' own, and the claim passes
        let c = claim_free(&l, &m, &good, |b| b, |d, w, pass, pv| solved(&l, &m, d, w, pass, pv, (Fr::zero(), Fr::zero())), mock_key).unwrap();
        assert_eq!(parts_of(&l, &m, &good, &c), [true; 4]);
        for _ in 0..5 {
            let mut bad = file(&l, &m);
            spoil(&mut rng, &mut bad);
            let c = claim_free(&l, &m, &bad, |b| b, |d, w, pass, pv| solved(&l, &m, d, w, pass, pv, (Fr::zero(), Fr::zero())), mock_key).expect("a statement over the solved sums");
            assert_eq!(parts_of(&l, &m, &bad, &c), [true, true, true, false], "G1 and G2 hold for garbage; GT does not");
            assert!(!passes(&l, &m, &bad, &c));
            assert!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &bad, &l.w).map_or(true, |(s, _)| s != m.s.scalar), "and the garbage does not open");
        }
    }
}

/// Attack 2. The elements published for the blinds are not tested to be the blinds'. A maker who publishes others (the
/// statement then runs on the weights THOSE give, which the module's own test of this does not do: there the elements
/// are changed after the claim is made, and the claim is refused for its public values, not by an equation) leaves a
/// constant in the equation of that group. It cannot use the constant to absorb an error of the file: the error's weight
/// is drawn from the published elements.
#[test]
fn elements_that_are_not_the_blinds_leave_a_constant_and_absorb_nothing() {
    let mut rng = StdRng::seed_from_u64(772);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let good = file(&l, &m);
    let honest = |d: &Dims<Fr>, w: &Weights<Fr>, _: &Pass<Fr, MockPairing>, _: &Public<Fr, MockPairing>| { let _ = d; aux(&l.q, &m.coins, w) };
    for which in 0..3 {
        let c = claim_free(&l, &m, &good, |mut b| { b[which] += Fr::one(); b }, honest, mock_key).unwrap();
        let mut want = [true; 4];
        want[1 + which] = false;
        assert_eq!(parts_of(&l, &m, &good, &c), want, "blind {which}: the statement ran on these weights, and one equation is off by the constant");
    }
    // a file with one f element off by delta, and the maker's best use of a free constant in G1: it first learns the
    // weights its true blinds give, takes the error under THOSE weights as the offset of its published element, and
    // claims again. The published element moves the seed, the error has another weight, and the offset absorbs nothing.
    let delta = Fr::from(7u64);
    let mut bad = file(&l, &m);
    bad.f[1][3][1] = bad.f[1][3][1].add(Mock(delta));
    let d = dims(&l);
    let mut offset = Fr::zero();
    for round in 0..6 {
        let mut seen = Fr::zero();
        let c = claim_free(&l, &m, &bad, |mut b| { b[0] += offset; b }, |_, w, pass, pv| {
            let x = aux(&l.q, &m.coins, w)?;
            let rs = r_sum(&m.s.rseed, &l.beacon, &ctx(&l), l.g, l.q.n, w.sigma)?;
            seen = sums(&d, w, &pv.zs, &m.s.small, &x, rs)?.0 - pass.t1.0;      // t1 - T1 under this round's weights
            Some(x)
        }, mock_key).unwrap();
        assert!(!seen.is_zero());
        assert_eq!(parts_of(&l, &m, &bad, &c), [true, false, true, true], "round {round}: the offset of the round before does not fit this round's weights");
        offset = seen;
    }
    // and with the offset AND the solved sums together: G1 and G2 hold by the solving, GT still refuses
    let c = claim_free(&l, &m, &bad, |mut b| { b[0] += Fr::from(5u64); b[1] += Fr::from(11u64); b }, |d, w, pass, pv| solved(&l, &m, d, w, pass, pv, (Fr::from(5u64), Fr::from(11u64))), mock_key).unwrap();
    assert_eq!(parts_of(&l, &m, &bad, &c), [true, true, true, false]);
    // a constant in the GT equation alone: nothing to solve there, the pins are all it holds
    let c = claim_free(&l, &m, &good, |mut b| { b[2] += Fr::from(3u64); b }, honest, mock_key).unwrap();
    assert_eq!(parts_of(&l, &m, &good, &c), [true, true, true, false]);
}

type Break = (&'static str, Box<dyn Fn(&mut MockFile)>);

/// Attack 3 (and a gap in the module's tests). Two elements whose weights differ in ONE family of weights only, one up
/// and one down by the same amount: a check whose weights of that family were all equal would pass it. The module's
/// tests have such a pair for the rows of f, the powers of sigma, the quotient powers and one alpha-copy; none for the
/// pair weights chi and psi, the legs, the chunks, the tie lists and their powers, the remainder powers, or the classes.
#[test]
fn a_pair_of_changes_that_only_one_family_of_weights_tells_apart_does_not_pass() {
    let mut rng = StdRng::seed_from_u64(773);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let good = file(&l, &m);
    let c = claim_of(&l, &m, &good).unwrap();
    assert!(passes(&l, &m, &good, &c));
    let one = Mock(Fr::one());
    macro_rules! pair {
        ($what:expr, $ct:ident, $up:expr, $down:expr) => {
            ($what, Box::new(move |$ct: &mut MockFile| { $up = $up.add(one); $down = $down.sub(one); }) as Box<dyn Fn(&mut MockFile)>)
        };
    }
    let breaks: Vec<Break> = vec![
        // G1
        pair!("chi: the two elements of an f pair", ct, ct.f[0][1][0], ct.f[0][1][1]),
        pair!("rho: two f rows", ct, ct.f[0][2][1], ct.f[1][2][1]),
        pair!("sigma in G1: two columns of f", ct, ct.f[1][4][0], ct.f[1][5][0]),
        pair!("sigma: two masks", ct, ct.ycol[2], ct.ycol[7]),
        pair!("quo: two quotient powers", ct, ct.quo[0], ct.quo[2]),
        pair!("rem: two remainder powers", ct, ct.rem[0].1, ct.rem[1].1),
        pair!("class 0 and 3: an f element and a mask", ct, ct.f[0][0][0], ct.ycol[0]),
        pair!("class 1 and 2: a quotient and a remainder power", ct, ct.quo[1], ct.rem[0].1),
        pair!("class 0 and 1: an f element and a quotient power", ct, ct.f[0][0][0], ct.quo[0]),
        // G2
        pair!("psi: the two elements of an h pair", ct, ct.h[1][2][0], ct.h[1][2][1]),
        pair!("lam: two legs of h", ct, ct.h[0][2][0], ct.h[4][2][0]),
        pair!("lam: two legs of s", ct, ct.s[0], ct.s[5]),
        pair!("lam: two legs of a quotient row", ct, ct.bquo[1][2][0], ct.bquo[1][3][0]),
        pair!("sigma in G2: two columns of h", ct, ct.h[3][2][1], ct.h[3][3][1]),
        pair!("rho in G2: two rows of the quotient bases", ct, ct.bquo[0][2][1], ct.bquo[1][2][1]),
        pair!("rho in G2: two rows of the remainder bases", ct, ct.brem[0][4][1], ct.brem[1][4][1]),
        pair!("cq: two chunks of a quotient cell", ct, ct.bquo[1][2][0], ct.bquo[1][2][2]),
        pair!("cr: two chunks of a remainder cell", ct, ct.brem[1][2][0], ct.brem[1][2][1]),
        pair!("tie: two tie lists", ct, ct.btie[1].2[3], ct.btie[2].2[3]),
        pair!("te: two exponents of a tie list", ct, ct.btie[4].2[0], ct.btie[4].2[5]),
        pair!("class 4 and 5: an h element and a leg scalar", ct, ct.h[2][0][0], ct.s[2]),
        pair!("class 5 and 6: a leg scalar and a quotient base", ct, ct.s[3], ct.bquo[0][3][0]),
        pair!("class 6 and 7: a quotient base and a remainder base", ct, ct.bquo[1][2][0], ct.brem[1][2][0]),
        pair!("class 7 and 8: a remainder base and a tie base", ct, ct.brem[1][2][0], ct.btie[0].2[0]),
        pair!("nu: a leg scalar and its alpha-copy", ct, ct.s[1], ct.as_[1]),
        pair!("nu: a quotient base and its alpha-copy", ct, ct.bquo[1][5][2], ct.abquo[1][5][2]),
        pair!("nu: a remainder base and its alpha-copy", ct, ct.brem[0][3][1], ct.abrem[0][3][1]),
        pair!("nu: a tie base and its alpha-copy", ct, ct.btie[7].2[2], ct.abtie[7].2[2]),
        // the pins' own cell against its neighbours
        pair!("the pins' quotient base and the next chunk's", ct, ct.bquo[0][1][0], ct.bquo[0][1][1]),
        pair!("the pins' remainder base and another leg's", ct, ct.brem[0][1][0], ct.brem[0][2][0]),
    ];
    for (what, f) in breaks {
        let mut ct = file(&l, &m);
        f(&mut ct);
        assert!(digest(&ct) != digest(&good), "{what}: the file changed");
        assert!(!passes(&l, &m, &ct, &c), "{what}: the honest file's claim");
        if let Some(c2) = claim_of(&l, &m, &ct) { assert!(!passes(&l, &m, &ct, &c2), "{what}: a fresh claim"); }
        if let Some(c2) = claim_fitted(&l, &m, &ct) { assert!(!passes(&l, &m, &ct, &c2), "{what}: a claim with fitted sums"); }
        if let Some(c2) = claim_free(&l, &m, &ct, |b| b, |d, w, pass, pv| solved(&l, &m, d, w, pass, pv, (Fr::zero(), Fr::zero())), mock_key) {
            assert!(!passes(&l, &m, &ct, &c2), "{what}: a claim with solved sums");
        }
    }
}

/// Attack 4 (and a gap). Z(tau) and Z0(tau) traded against each other: every quotient base made of Z' = a Z(tau) and
/// every remainder base of Z0' = Z0(tau) + (Z(tau) - Z') / Z(rho), with the key, its copy and the masked scalar made of
/// Z'. Then L_rho(tau) + Z0(tau) = Z' / Z(rho) + Z0': the pass-through of L_rho + Z0 could not tell. Only the weight
/// `mix` on Z0 does, and no test of the module would notice if it were 1.
#[test]
fn z_and_z0_traded_against_each_other_are_told_apart_by_mix_alone() {
    let mut rng = StdRng::seed_from_u64(774);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let c = &m.coins;
    let d = dims(&l);
    let z: Fr = l.q.pts[..l.q.d() - 1].iter().map(|p| c.tau - p).product();
    let z0: Fr = l.q.p0.iter().map(|p| c.tau - p).product();
    let a = Fr::from(3u64);
    let (z_new, z0_new) = (a * z, z0 + (z - a * z) * d.lead);
    assert_eq!(z * d.lead + z0, z_new * d.lead + z0_new, "what an unweighted L_rho + Z0 would see is the same");
    let pik0 = c.pi * (Fr::one() + c.eps);
    let sleg0 = match l.grid.legs()[0].kind { LegKind::E => c.s[0], LegKind::O => c.s[1], LegKind::V => c.s[2] };
    let kappa_new = pik0 * sleg0 * z_new * d.lead;
    let mut ct = file(&l, &m);
    for cube in [&mut ct.bquo, &mut ct.abquo] { for row in cube.iter_mut() { for cell in row.iter_mut() { for e in cell.iter_mut() { *e = e.mul(a); } } } }
    let b = z0_new * z0.inverse().unwrap();
    for cube in [&mut ct.brem, &mut ct.abrem] { for row in cube.iter_mut() { for cell in row.iter_mut() { for e in cell.iter_mut() { *e = e.mul(b); } } } }
    ct.akappa = Mock(c.alpha * kappa_new);
    ct.masked = m.s.scalar;
    for (x, k) in ct.masked.iter_mut().zip(mock_key(kappa_new)) { *x ^= k; }
    let c2 = claim_fitted(&l, &m, &ct).expect("the key, its copy and the masked scalar are the traded Z's");
    assert_eq!(parts_of(&l, &m, &ct, &c2), [true, true, true, false], "every sum and every other pin holds; the mixed pass-through does not");
    assert!(decrypt(&l.q, &l.ext, &l.grid, &l.phi, &ct, &l.w).map_or(true, |(s, _)| s != m.s.scalar), "and the file does not open to the scalar");
}

/// A gap in the module's tests: the share's point reaches the checker's equations only through the proof's public values
/// (`inputs`). The module's test of "another share's point" changes the registered seed's commitment with it, so it
/// would pass even if the point were in no digest. Here the point alone differs.
#[test]
fn gap_a_claim_is_refused_under_another_point_alone_and_under_each_other_public_value_alone() {
    let mut rng = StdRng::seed_from_u64(775);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let ct = file(&l, &m);
    let c = claim_of(&l, &m, &ct).unwrap();
    let rseed = commit_r(&m.s.rseed);
    assert_eq!(parts(&l, &rseed, &ct, &point(&m), &c).unwrap(), [true; 4]);
    let other = loop { let s: [u8; 32] = rng.gen(); if let Some(p) = point_of(&s) { break p; } };
    assert_eq!(parts(&l, &rseed, &ct, &other, &c).unwrap(), [false, true, true, true], "another point: the equations hold, the proof is for other public values");
    // a statement run on another beacon than the checker's (so r of another stream), on the weights the checker derives
    let d = dims(&l);
    let secret = commit_secret(&m.s);
    let base = claim_base(&d, &ctx(&l), &digest(&ct), &l.beacon, &rseed, &secret);
    let bl = blinds::<Fr>(&m.s.blind, &base);
    let elements = (Mock(bl[0]), Mock(bl[1]), Mock(bl[2]));
    let seed = weights_seed::<Fr, MockPairing>(&base, &elements);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, &ct, &w).unwrap();
    let pv = public(&l.q, &l.phi, &d, &ct, &w, pass.y).unwrap();
    let x = aux(&l.q, &m.coins, &w).unwrap();
    let other_beacon = [9u8; 32];
    let out = statement(&d, &ctx(&l), &base, &seed, &other_beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs, &m.s, &x, mock_key).unwrap();
    let c2 = Claim { secret, blinds: elements, aux: out.aux, sums: out.sums, inputs: inputs(&d, &ctx(&l), &base, &seed, &other_beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs) };
    assert_eq!(parts_of(&l, &m, &ct, &c2), [false, true, false, true], "r of another beacon: the G2 sum is another file's, and the proof names the other beacon");
    // other sizes: the same lock with another range (a statement about r in another range)
    let mut d2 = dims(&l);
    d2.g += 1;
    let out = statement(&d2, &ctx(&l), &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs, &m.s, &x, mock_key).unwrap();
    let c3 = Claim { secret, blinds: elements, aux: out.aux, sums: out.sums, inputs: inputs(&d2, &ctx(&l), &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs) };
    assert!(!parts_of(&l, &m, &ct, &c3)[0], "a statement over other sizes is a proof for other public values");
    // a statement run for another context than the checker's (so r of another stream)
    let other_ctx = context_of(b"another lock, maker or point");
    let out = statement(&d, &other_ctx, &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs, &m.s, &x, mock_key).unwrap();
    let c4 = Claim { secret, blinds: elements, aux: out.aux, sums: out.sums, inputs: inputs(&d, &other_ctx, &base, &seed, &l.beacon, &rseed, &secret, &ct.masked, &point(&m), &pv.zs) };
    assert_eq!(parts_of(&l, &m, &ct, &c4), [false, true, false, true], "r of another context: the G2 sum is another file's, and the proof names the other context");
}

/// whether epsilon zeroes none of the K1 rows (`sample`'s condition on it)
fn rows_stand(eps: Fr, l: &Lock) -> bool {
    (0..l.grid.k1).all(|k| !(Fr::one() + eps * l.ext.omega.pow([2 * k as u64])).is_zero())
}

/// Coins at the edge of `sample`'s conditions, all of which the statement takes: the file still passes and still opens.
/// (tau = 0 leaves every remainder power the identity; y = 0 or a witness whose masks sum to zero leaves Psi = 0.)
#[test]
fn coins_at_the_edge_of_the_conditions_pass_and_open() {
    let mut rng = StdRng::seed_from_u64(776);
    type Edge = (&'static str, Box<dyn Fn(&mut Coins<Fr>, &Lock)>);
    let edges: Vec<Edge> = vec![
        ("tau = 0", Box::new(|c, _| c.tau = Fr::zero())),
        ("tau = 1 (where 1 is not a point)", Box::new(|c, l| if !l.q.pts.contains(&Fr::one()) { c.tau = Fr::one() })),
        ("upsilon = 1", Box::new(|c, _| c.ups = Fr::one())),
        ("upsilon = -1", Box::new(|c, _| c.ups = -Fr::one())),
        ("upsilon = omega", Box::new(|c, l| c.ups = l.ext.omega)),
        ("upsilon = 1 / omega", Box::new(|c, l| c.ups = l.ext.omega.inverse().unwrap())),
        ("every mask zero", Box::new(|c, _| c.y.iter_mut().for_each(|y| *y = Fr::zero()))),
        ("the witness's masks sum to zero", Box::new(|c, l| { let s: Fr = c.y.iter().zip(&l.w).skip(1).filter(|(_, b)| **b).map(|(y, _)| *y).sum(); c.y[0] = -s; })),
        ("omega12 = 0", Box::new(|c, _| c.om12 = Fr::zero())),
        // (where that epsilon zeroes none of the K1 rows: with K1 = n/2 the row "past the last" is the first again, and
        // 1 = -omega^(-n/2) is the bad epsilon of row n/4)
        ("epsilon = 1", Box::new(|c, l| if rows_stand(Fr::one(), l) { c.eps = Fr::one() })),
        ("epsilon zeroes the row past the last", Box::new(|c, l| { let e = -l.ext.omega.pow([2 * l.grid.k1 as u64]).inverse().unwrap(); if rows_stand(e, l) { c.eps = e } })),
        ("every scalar one", Box::new(|c, _| { c.pi = Fr::one(); c.s = [Fr::one(); 3]; c.eta = [Fr::one(); 3]; c.zeta = Fr::one(); c.zeta1 = Fr::one(); c.zeta2 = Fr::one(); c.alpha = Fr::one(); c.om22 = Fr::one(); })),
        ("alpha = -1", Box::new(|c, _| c.alpha = -Fr::one())),
        ("tau = 0, upsilon = 1, masks zero together", Box::new(|c, _| { c.tau = Fr::zero(); c.ups = Fr::one(); c.y.iter_mut().for_each(|y| *y = Fr::zero()); })),
    ];
    for (n, k1, k2, jq, jr, cosets) in [(8usize, 2usize, 2usize, 3usize, 2usize, true), (4, 2, 1, 2, 1, false), (8, 4, 1, 1, 1, true)] {
        for (what, edge) in &edges {
            let l = lock_of(&mut rng, n, k1, k2, jq, jr, 256, cosets);
            let mut m = maker(&mut rng, &l);
            edge(&mut m.coins, &l);
            m.s.small = small_of(&m.coins);
            let ct = file(&l, &m);
            let c = claim(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &l.beacon, &ct, &point(&m), &m.coins, &m.s).unwrap_or_else(|| panic!("{what}: the statement takes these coins, and the maker's own check its file"));
            assert!(passes(&l, &m, &ct, &c), "{what}: passes (n {n}, K1 {k1}, cosets {cosets})");
            let opened = decrypt(&l.q, &l.ext, &l.grid, &l.phi, &ct, &l.w).unwrap_or_else(|| panic!("{what}: opens (n {n}, K1 {k1}, cosets {cosets})"));
            assert_eq!(opened.0, m.s.scalar, "{what}: to the scalar");
        }
    }
}

/// What the proof fixes: `statement` takes the function from kappa to the key as an argument (so that it runs over a
/// mock group), and the proved program gives it the one function (`run(job, bls::key)` in `filecheck-guest`; a checker
/// verifies a proof against that program's verification key). A proof of "`statement` returned this for some secret"
/// with that function left to the prover would say nothing of the masked scalar: here the maker's function returns
/// masked XOR scalar whatever kappa is, the file's masked scalar is noise, every equation holds, `check` passes, and
/// the file opens to another scalar.
#[test]
fn model_the_key_function_is_part_of_the_statement_or_the_masked_scalar_is_free() {
    let mut rng = StdRng::seed_from_u64(777);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let mut ct = file(&l, &m);
    ct.masked = rng.gen();
    let masked = ct.masked;
    let scalar = m.s.scalar;
    let lying_key = move |_: Fr| -> [u8; 32] { let mut k = masked; for (a, b) in k.iter_mut().zip(scalar) { *a ^= b; } k };
    let c = claim_free(&l, &m, &ct, |b| b, |_, w, _, _| aux(&l.q, &m.coins, w), lying_key).expect("the statement, with the maker's key function");
    assert!(passes(&l, &m, &ct, &c), "check passes");
    let opened = decrypt(&l.q, &l.ext, &l.grid, &l.phi, &ct, &l.w).expect("the group elements are the encryption's").0;
    assert!(opened != m.s.scalar && point_of(&opened) != Some(point(&m)), "the file opens to another scalar than the point's");
    // with the key function the module's own claim uses, the same file has no statement at all
    assert!(claim_of(&l, &m, &ct).is_none());
}
