//! What a claim of `filecheck` gives away. With the exponents in the clear (`Mock`) a test can say exactly which value a
//! reader of a claim holds. From the independent review of the module (2026-12-25), which wrote these against an
//! earlier state of it and found three ways a careless maker gave a reader a value that is in no file; the module now
//! closes them (a maker's own claim is given only for a file that passes its own check, the stream of r is keyed by the
//! claim's context), and the tests here show both the closing and, with a maker that does not test itself, the leak.
use ark_ff::{Field, One, UniformRand, Zero};
use rand::{rngs::StdRng, Rng, SeedableRng};
use tacit_taxis::ext::Ext;
use tacit_taxis::filecheck::*;
use tacit_taxis::forms::Forms;
use tacit_taxis::grid::{encrypt, sample, Ciphertext, Coins, Grid, LegKind};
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

struct Lock { q: Qap<Fr>, ext: Ext<Fr>, grid: Grid, phi: Vec<Vec<Fr>>, g: u64, beacon: [u8; 32], context: Vec<u8> }

fn lock(rng: &mut StdRng) -> Lock {
    let (n, k1, k2, jq, jr) = (8usize, 2usize, 2usize, 3usize, 2usize);
    let ext = Ext::new(n, Fr::from(5u64));
    let (s, _) = planted(rng, 9, 4, 4);
    let q = Qap::setup_cosets(&s);
    let phi = forms::<Fr, _>(rng, s.n + 1, n);
    Lock { q, ext, grid: Grid::new(n, k1, k2).chunks(jq, jr), phi, g: 1 << 40, beacon: rng.gen(), context: b"a lock, a maker, a point".to_vec() }
}
fn dims(l: &Lock) -> Dims<Fr> { dims_of(&l.q, &l.ext, &l.grid, l.g) }

struct Maker { coins: Coins<Fr>, s: Secret<Fr> }

/// a maker of a share the context names: the stream of its r is the seed's, the beacon's and the context's
fn maker_in(rng: &mut StdRng, l: &Lock, context: &[u8]) -> Maker {
    let rseed: [u8; 32] = rng.gen();
    let mut coins = sample(rng, &l.q, &l.ext, &l.grid, l.g);
    coins.r = beacon_r(&rseed, &l.beacon, &context_of(context), l.g, l.q.n).unwrap();
    let scalar = loop { let x: [u8; 32] = rng.gen(); if point_of(&x).is_some() { break x; } };
    Maker { s: Secret { small: small_of(&coins), rseed, salt: rng.gen(), blind: rng.gen(), scalar }, coins }
}
fn maker(rng: &mut StdRng, l: &Lock) -> Maker { maker_in(rng, l, &l.context) }
fn point(m: &Maker) -> [u8; 33] { point_of(&m.s.scalar).unwrap() }
fn file(l: &Lock, m: &Maker) -> MockFile { encrypt(&l.q, &l.ext, &l.grid, &l.phi, l.g, &m.coins, m.s.scalar) }
/// the maker's own claim: given only for a file that passes
fn own(l: &Lock, m: &Maker, ct: &MockFile, context: &[u8], beacon: &[u8; 32], phi: &Vec<Vec<Fr>>) -> Option<MockClaim> {
    claim(&l.q, &l.ext, &l.grid, phi, l.g, context, beacon, ct, &point(m), &m.coins, &m.s)
}
/// the claim of a maker that does not test itself
fn untested(l: &Lock, m: &Maker, ct: &MockFile, context: &[u8], beacon: &[u8; 32], phi: &Vec<Vec<Fr>>) -> Option<MockClaim> {
    claim_with(&l.q, &l.ext, &l.grid, phi, l.g, context, beacon, ct, &point(m), &m.s, |w, _| aux(&l.q, &m.coins, w))
}

/// What a reader of a claim holds beyond the file, in each group: the claim's sum less its blind's element (the
/// encoding of the statement's unblinded sum) less the same sum of the FILE's elements, which the reader computes.
/// All three are the identity when the statement's sums are the file's: then the claim adds nothing to the file.
fn beyond_the_file(l: &Lock, context: &[u8], beacon: &[u8; 32], phi: &Vec<Vec<Fr>>, rseed: &[u8; 32], ct: &MockFile, c: &MockClaim) -> ([Mock<Fr>; 3], Weights<Fr>) {
    let d = dims(l);
    let base = claim_base(&d, &context_of(context), &digest(ct), beacon, rseed, &c.secret);
    let seed = weights_seed::<Fr, MockPairing>(&base, &c.blinds);
    let w = Weights::derive(&seed, &d);
    let pass = combination(&d, ct, &w).unwrap();
    let pv = public(&l.q, phi, &d, ct, &w, pass.y).unwrap();
    let mu = Fold::<Fr>::derive(&seed, &c.aux);
    ([
        Mock(c.sums[0]).sub(c.blinds.0).sub(pass.t1.add(pv.y.mul(mu.y))),
        Mock(c.sums[1]).sub(c.blinds.1).sub(pass.t2.add(pv.pz.mul(mu.pz)).add(pv.p0.mul(mu.p0))),
        Mock(c.sums[2]).sub(c.blinds.2).sub(pv.ga.mul(mu.a).add(pv.gb.mul(mu.b)).add(pv.gl.mul(mu.l)).add(ct.akappa.mul(mu.k))),
    ], w)
}

/// The claim's privacy as the module states it: a maker's own claim for its file gives a reader three uniform field
/// elements and three elements that the file's own sums and those field elements determine. Nothing beyond the file.
/// And a share of its own (a context of its own) has blinds of its own.
#[test]
fn a_makers_own_claim_adds_nothing_to_its_file() {
    let mut rng = StdRng::seed_from_u64(881);
    let l = lock(&mut rng);
    let zero = Mock(Fr::zero());
    let mut seen = vec![];
    for context in [&b"a lock, a maker, a point"[..], b"another context", b"a third"] {
        let m = maker_in(&mut rng, &l, context);
        let ct = file(&l, &m);
        let rseed = commit_r(&m.s.rseed);
        let c = own(&l, &m, &ct, context, &l.beacon, &l.phi).expect("the maker's own claim");
        assert!(check(&l.q, &l.ext, &l.grid, &l.phi, l.g, context, &l.beacon, &rseed, &ct, &point(&m), &c));
        assert_eq!(beyond_the_file(&l, context, &l.beacon, &l.phi, &rseed, &ct, &c).0, [zero; 3]);
        // asked again, the maker gives the same claim: one claim has one set of blinds, however often it is made
        let again = own(&l, &m, &ct, context, &l.beacon, &l.phi).unwrap();
        assert!(again.blinds == c.blinds && again.sums == c.sums);
        seen.push(c.blinds);
    }
    assert!(seen[0] != seen[1] && seen[1] != seen[2] && seen[0] != seen[2]);
}

/// A claim for a file under a beacon or a context the file was not made under (the beacon was drawn again; the tool was
/// run with the wrong one). The statement's r is then another stream's, its G2 sum is not the file's, and its blind's
/// element is published beside it: a reader would hold [(rs' - rs) c]_2, with rs' - rs the sum under sigma of the
/// differences of the two streams and [c]_2 an element it can compute from the file. That value is in no file. A
/// maker's own claim gives none: it is `None` for a beacon or a context that is not its file's. What follows it here is
/// what a maker that did not test itself would have given out.
#[test]
fn a_claim_under_another_beacon_or_context_would_give_a_value_in_no_file_and_the_makers_own_gives_none() {
    let mut rng = StdRng::seed_from_u64(882);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let ct = file(&l, &m);
    let rseed = commit_r(&m.s.rseed);
    let other: [u8; 32] = rng.gen();
    assert!(own(&l, &m, &ct, &l.context, &other, &l.phi).is_none(), "the maker's own claim: none under another beacon");
    assert!(own(&l, &m, &ct, b"another context", &l.beacon, &l.phi).is_none(), "and none under another context");
    assert!(own(&l, &m, &ct, &l.context, &l.beacon, &l.phi).is_some());

    let c = untested(&l, &m, &ct, &l.context, &other, &l.phi).expect("a maker that does not test itself makes the claim all the same");
    assert!(!check(&l.q, &l.ext, &l.grid, &l.phi, l.g, &l.context, &other, &rseed, &ct, &point(&m), &c), "it does not pass");
    let (beyond, w) = beyond_the_file(&l, &l.context, &other, &l.phi, &rseed, &ct, &c);
    let zero = Mock(Fr::zero());
    assert_eq!((beyond[0], beyond[2]), (zero, zero), "G1 and GT: the file's own sums");
    assert!(beyond[1] != zero, "G2: not the file's");
    // what it is, from the secret: (1 + nu alpha) class4 psi0 (rs' - rs) sum_l lam_l s_l
    let cn = &m.coins;
    let sleg: Vec<Fr> = l.grid.legs().iter().map(|leg| (match leg.kind { LegKind::E => cn.s[0], LegKind::O => cn.s[1], LegKind::V => cn.s[2] }) * cn.ups.pow([leg.exp as u64])).collect();
    let rs_file = cn.r.iter().rev().fold(Fr::zero(), |acc, r| acc * w.sigma + Fr::from(*r));
    let rs_other = r_sum(&m.s.rseed, &other, &context_of(&l.context), l.g, l.q.n, w.sigma).unwrap();
    let legsum: Fr = w.lam.iter().zip(&sleg).map(|(a, b)| *a * b).sum();
    assert_eq!(beyond[1], Mock((Fr::one() + w.nu * cn.alpha) * w.class[4] * w.psi[0] * (rs_other - rs_file) * legsum));
    // and from the file alone a reader has [c]_2 = class4 psi0 sum_l lam_l (s_l + nu alpha s_l): the two are a pair ([c], [(rs' - rs) c])
    let c2 = Mock::<Fr>::msm(&ct.s, &w.lam).add(Mock::<Fr>::msm(&ct.as_, &w.lam).mul(w.nu)).mul(w.class[4] * w.psi[0]);
    assert_eq!(beyond[1], c2.mul(rs_other - rs_file));

    // the same under another context: the stream of r is the context's too
    let c = untested(&l, &m, &ct, b"another context", &l.beacon, &l.phi).expect("made all the same");
    let (beyond, w) = beyond_the_file(&l, b"another context", &l.beacon, &l.phi, &rseed, &ct, &c);
    assert_eq!((beyond[0], beyond[2]), (zero, zero));
    let rs_file = cn.r.iter().rev().fold(Fr::zero(), |acc, r| acc * w.sigma + Fr::from(*r));
    let rs_other = r_sum(&m.s.rseed, &l.beacon, &context_of(b"another context"), l.g, l.q.n, w.sigma).unwrap();
    let c2 = Mock::<Fr>::msm(&ct.s, &w.lam).add(Mock::<Fr>::msm(&ct.as_, &w.lam).mul(w.nu)).mul(w.class[4] * w.psi[0]);
    assert!(beyond[1] != zero && beyond[1] == c2.mul(rs_other - rs_file));
}

/// What `claim_base` does not name. The blinds are a function of the sizes, the context, the file, the beacon and the
/// two commitments; the statement's sums are also a function of the system's columns (through the handed-over sums) and
/// the forms. A maker led to claim one file in one context under two sets of forms (or two systems of one size) would
/// use one set of blinds, one set of weights and one fold twice: the difference of the two claims' G2 sums is the
/// difference of the two unblinded sums, a known-coefficient function of the coins, in the clear. A maker's own claim
/// is given for the forms and the system its file passes under and for no others, so it never makes the second; a file
/// as written holds its header, which names the forms, under its hash. What follows the first lines here is what a
/// maker that did not test itself would have given out.
#[test]
fn one_context_under_two_sets_of_forms_would_spend_one_set_of_blinds_twice_and_the_makers_own_claim_is_for_one() {
    let mut rng = StdRng::seed_from_u64(883);
    let l = lock(&mut rng);
    let m = maker(&mut rng, &l);
    let ct = file(&l, &m);
    let phi2 = forms::<Fr, _>(&mut rng, l.q.n + 1, l.ext.n);
    assert!(own(&l, &m, &ct, &l.context, &l.beacon, &l.phi).is_some() && own(&l, &m, &ct, &l.context, &l.beacon, &phi2).is_none(), "the maker's own claim: for its file's forms alone");

    let c1 = untested(&l, &m, &ct, &l.context, &l.beacon, &l.phi).unwrap();
    let c2 = untested(&l, &m, &ct, &l.context, &l.beacon, &phi2).unwrap();
    assert!(c1.blinds == c2.blinds && c1.secret == c2.secret && c1.aux == c2.aux, "one claim base: the same blinds, the same weights, the same fold");
    assert!(c1.inputs != c2.inputs, "two statements");
    assert!(c1.sums[0] == c2.sums[0] && c1.sums[2] == c2.sums[2] && c1.sums[1] != c2.sums[1]);
    // the difference, from the secret: the blind is gone from it
    let d = dims(&l);
    let base = claim_base(&d, &context_of(&l.context), &digest(&ct), &l.beacon, &commit_r(&m.s.rseed), &c1.secret);
    let w = Weights::derive(&weights_seed::<Fr, MockPairing>(&base, &c1.blinds), &d);
    let x = aux(&l.q, &m.coins, &w).unwrap();
    let rs = r_sum(&m.s.rseed, &l.beacon, &context_of(&l.context), l.g, l.q.n, w.sigma).unwrap();
    let sigma = geometric(w.sigma, l.q.n + 1);
    let t2 = |phi: &Vec<Vec<Fr>>| sums(&d, &w, &phi.apply(&sigma), &m.s.small, &x, rs).unwrap().1;
    assert_eq!(c1.sums[1] - c2.sums[1], t2(&l.phi) - t2(&phi2), "a field element that only the coins and public weights make");
    assert!(!(t2(&l.phi) - t2(&phi2)).is_zero());
    // other sizes are another base: the blinds are not the same (here another range)
    let d2 = Dims { g: d.g + 1, ..d.clone() };
    assert!(claim_base(&d2, &context_of(&l.context), &digest(&ct), &l.beacon, &commit_r(&m.s.rseed), &c1.secret) != base);
}

/// r is a stream of the seed, the beacon and the claim's context (`r_key`). One seed under one beacon gives two shares
/// (two contexts) two streams; the file of each passes under its own context and not under the other's. Two files for
/// ONE share under one seed and one beacon would have the same r: a maker makes one file a share.
#[test]
fn one_seed_under_one_beacon_gives_two_shares_two_streams_of_r() {
    let mut rng = StdRng::seed_from_u64(884);
    let l = lock(&mut rng);
    let m1 = maker_in(&mut rng, &l, b"share one");
    let mut m2 = maker_in(&mut rng, &l, b"share two");
    m2.s.rseed = m1.s.rseed;
    m2.coins.r = beacon_r(&m2.s.rseed, &l.beacon, &context_of(b"share two"), l.g, l.q.n).unwrap();
    let differ = m1.coins.r[1..].iter().zip(&m2.coins.r[1..]).filter(|(a, b)| a != b).count();
    assert!(differ > l.q.n - 2, "one seed, one beacon, two contexts: two streams");
    let (ct1, ct2) = (file(&l, &m1), file(&l, &m2));
    for (m, ct, context, other) in [(&m1, &ct1, &b"share one"[..], &b"share two"[..]), (&m2, &ct2, b"share two", b"share one")] {
        let c = own(&l, &m, ct, context, &l.beacon, &l.phi).expect("the share's own claim");
        assert!(check(&l.q, &l.ext, &l.grid, &l.phi, l.g, context, &l.beacon, &commit_r(&m.s.rseed), ct, &point(m), &c));
        assert!(own(&l, &m, ct, other, &l.beacon, &l.phi).is_none(), "not the other share's");
    }
    // the same context, seed and beacon: the same r, whatever the other coins
    let mut m3 = maker_in(&mut rng, &l, b"share one");
    m3.s.rseed = m1.s.rseed;
    m3.coins.r = beacon_r(&m3.s.rseed, &l.beacon, &context_of(b"share one"), l.g, l.q.n).unwrap();
    assert!(m3.coins.r == m1.coins.r && m3.coins.tau != m1.coins.tau);
}
