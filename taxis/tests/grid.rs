use ark_ff::{One, UniformRand, Zero};
use rand::{rngs::StdRng, Rng, SeedableRng};
use tacit_taxis::ext::Ext;
use tacit_taxis::grid::*;
use tacit_taxis::opening::Qap;
use tacit_taxis::pairing::{Bls12, MockPairing};
use tacit_taxis::system::{dot, Constraint, System};
use tacit_taxis::weights2::forms;

type Fr = ark_bls12_381::Fr;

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
fn non_witness(s: &System<Fr>, w: &[bool]) -> Option<Vec<bool>> {
    (1..w.len()).find_map(|i| { let mut w2 = w.to_vec(); w2[i] = !w2[i];
        let wf: Vec<Fr> = w2.iter().map(|&b| if b { Fr::one() } else { Fr::zero() }).collect();
        if s.is_witness(&wf) { None } else { Some(w2) } })
}

#[test]
fn grid_covers_every_copy_once() {
    for (n, k1, k2) in [(4usize, 1usize, 2usize), (4, 2, 1), (8, 2, 2), (16, 4, 2)] {
        let g = Grid::new(n, k1, k2);
        let mut seen = vec![];
        for leg in g.legs() { for a in 0..k1 { seen.push(g.cell(a, &leg).0); } }
        assert_eq!(seen.len(), 3 * n / 2);
        for k in 0..n { assert_eq!(seen.iter().filter(|c| **c == CopyId::U(k)).count(), 1, "U_{k} once"); }
        for j in 0..n / 2 { assert_eq!(seen.iter().filter(|c| **c == CopyId::V(j)).count(), 1, "V_{j} once"); }
        assert_eq!(g.cell(0, &g.legs()[0]).0, CopyId::U(0), "the key copy is (0, (E, 0))");
    }
}

#[test]
fn grid_decrypts_with_the_mock_pairing() {
    let mut rng = StdRng::seed_from_u64(91);
    for (n, k1, k2) in [(4usize, 1usize, 2usize), (4, 2, 1), (8, 2, 2), (8, 4, 1)] {
        let ext = Ext::new(n, Fr::from(5u64));
        let grid = Grid::new(n, k1, k2);
        for _ in 0..3 {
            let (s, w) = planted(&mut rng, 7, 3, 5);
            let q = Qap::setup_cosets(&s);
            let phi = forms::<Fr, _>(&mut rng, s.n + 1, n);
            let c = sample(&mut rng, &q, &ext, &grid, 256);
            let msg: [u8; 32] = rng.gen();
            let ct: Ciphertext<Fr, MockPairing> = encrypt(&q, &ext, &grid, &phi, 256, &c, msg);
            let (m, t) = decrypt(&q, &ext, &grid, &phi, &ct, &w).expect("a witness decrypts on the grid");
            assert_eq!(m, msg, "n {n}, K1 {k1}, K2 {k2}");
            assert_eq!(t as u128, w.iter().zip(&c.r).filter(|(b, _)| **b).map(|(_, r)| *r).sum::<u128>());
            if let Some(w2) = non_witness(&s, &w) { assert!(decrypt(&q, &ext, &grid, &phi, &ct, &w2).is_none()); }
        }
    }
}

#[test]
fn grid_decrypts_over_bn254() {
    let mut rng = StdRng::seed_from_u64(92);
    let (n, k1, k2) = (4usize, 1usize, 2usize);
    let ext = Ext::new(n, Fr::from(5u64));
    let grid = Grid::new(n, k1, k2);
    let (s, w) = planted(&mut rng, 5, 2, 3);
    let q = Qap::setup_cosets(&s);
    let phi = forms::<Fr, _>(&mut rng, s.n + 1, n);
    let c = sample(&mut rng, &q, &ext, &grid, 64);
    let msg: [u8; 32] = rng.gen();
    let ct: Ciphertext<Fr, Bls12> = encrypt(&q, &ext, &grid, &phi, 64, &c, msg);
    assert_eq!(decrypt(&q, &ext, &grid, &phi, &ct, &w).expect("over BN254").0, msg);
}

/// chunked powers (Section 5.2): J quotient chunks and J' remainder chunks decrypt the same, with fewer published powers
#[test]
fn chunked_powers_decrypt() {
    let mut rng = StdRng::seed_from_u64(95);
    let ext = Ext::new(4, Fr::from(5u64));
    for (jq, jr) in [(1usize, 1usize), (2, 1), (3, 2), (5, 4)] {
        let (s, w) = planted(&mut rng, 9, 4, 4);
        let q = Qap::setup_cosets(&s);
        if s.core().len() % jr != 0 { continue; }
        let grid = Grid::new(4, 1, 2).chunks(jq, jr);
        let phi = forms::<Fr, _>(&mut rng, s.n + 1, 4);
        let c = sample(&mut rng, &q, &ext, &grid, 256);
        let msg: [u8; 32] = rng.gen();
        let ct: Ciphertext<Fr, MockPairing> = encrypt(&q, &ext, &grid, &phi, 256, &c, msg);
        let (dq, dr) = grid.deltas(&q);
        assert!(jq * dq >= q.d() && ct.quo.len() == dq, "J Delta >= D, and only Delta quotient powers");
        assert!(ct.rem.iter().all(|(k, _)| *k < dr), "remainder powers below Delta'");
        assert_eq!(decrypt(&q, &ext, &grid, &phi, &ct, &w).expect("chunked decrypts").0, msg, "J {jq}, J' {jr}");
    }
}

/// the centered sampler keeps r(w) - c_w small and symmetric whatever the weight of w (Definition 5.3)
#[test]
fn centered_sampler_and_center() {
    let mut rng = StdRng::seed_from_u64(96);
    let (n, g) = (200usize, 1u64 << 12);
    for wt in [0usize, 50, 100, 200] {
        let mut maxdev = 0i128;
        for _ in 0..200 {
            let r = centered_r(&mut rng, n, g);
            assert!(r[0] >= 2, "r_0 stays a positive integer");
            let mut w = vec![false; n + 1]; w[0] = true; for i in 1..=wt { w[i] = true; }
            let rw: i128 = r.iter().zip(&w).filter(|(_, b)| **b).map(|(x, _)| *x as i128).sum();
            maxdev = maxdev.max((rw - centered_c(&w, g)).abs());
        }
        // about sqrt((1 + N/4)(g^2)/12): for N = 200, g = 4096 that is ~ 8,400; allow 6 sigma
        assert!(maxdev < 6 * 8_500, "weight {wt}: max |r(w) - c_w| = {maxdev}");
    }
}

/// Table 4's extension field: T^4608 - 5 is irreducible over BN254's scalar field (5 is neither a square nor a cube, and
/// not in -4 F_q^4), and a reducible choice is refused.
#[test]
fn table4_extension_is_a_field() {
    use ark_bls12_381::Fr;
    use tacit_taxis::lock::{EXT_C0, TABLE4};
    let _ = tacit_taxis::ext::Ext::new(TABLE4.n, Fr::from(EXT_C0));
    let r = std::panic::catch_unwind(|| tacit_taxis::ext::Ext::new(4, Fr::from(25u64)));
    assert!(r.is_err(), "25 is a square: T^4 - 25 is reducible");
}

/// SC14-02: a file whose quotient or remainder list does not have the shape of this system's QAP is refused by
/// `fits`, and `decrypt` returns nothing instead of panicking in a multi-scalar sum
#[test]
fn a_file_whose_lists_do_not_fit_is_refused_and_never_panics() {
    let mut rng = StdRng::seed_from_u64(92);
    let (n, k1, k2) = (8usize, 2usize, 2usize);
    let ext = Ext::new(n, Fr::from(5u64));
    let grid = Grid::new(n, k1, k2);
    let (s, w) = planted(&mut rng, 7, 3, 5);
    let q = Qap::setup_cosets(&s);
    let phi = forms::<Fr, _>(&mut rng, s.n + 1, n);
    let c = sample(&mut rng, &q, &ext, &grid, 256);
    let msg: [u8; 32] = rng.gen();
    let good: Ciphertext<Fr, MockPairing> = encrypt(&q, &ext, &grid, &phi, 256, &c, msg);
    assert!(fits(&q, &grid, &good));
    assert_eq!(decrypt(&q, &ext, &grid, &phi, &good, &w).expect("whole").0, msg);
    assert!(good.rem.len() >= 2, "the test needs two remainder keys");
    let breaks: Vec<(&str, Box<dyn Fn(&mut Ciphertext<Fr, MockPairing>)>)> = vec![
        ("a quotient power short", Box::new(|ct| { ct.quo.pop(); })),
        ("a quotient power too many", Box::new(|ct| { let e = ct.quo[0]; ct.quo.push(e); })),
        ("no quotient powers", Box::new(|ct| ct.quo.clear())),
        ("a remainder power short", Box::new(|ct| { ct.rem.pop(); })),
        ("a remainder power too many", Box::new(|ct| { let e = ct.rem[0]; ct.rem.push(e); })),
        ("two remainder keys swapped", Box::new(|ct| { let (a, b) = (ct.rem[0].0, ct.rem[1].0); ct.rem[0].0 = b; ct.rem[1].0 = a; })),
        ("a remainder key past the chunk", Box::new(|ct| { let last = ct.rem.len() - 1; ct.rem[last].0 += 1_000_000; })),
    ];
    for (what, f) in breaks {
        let mut ct = encrypt(&q, &ext, &grid, &phi, 256, &c, msg);
        f(&mut ct);
        assert!(!fits(&q, &grid, &ct), "{what}");
        assert!(decrypt(&q, &ext, &grid, &phi, &ct, &w).is_none(), "{what}");
    }
}

/// SC14-01: the search stops at `SEARCH_SIGMAS` standard deviations. An honest t (the sampler's r(w) less Dec's center)
/// stays far inside that bound, and at txBTC generation one's size the bound is a small part of the full range
#[test]
fn the_search_bound_keeps_every_honest_t_and_cuts_the_range() {
    use tacit_taxis::search::{search_bound, SEARCH_SIGMAS};
    let mut rng = StdRng::seed_from_u64(93);
    for (n, g) in [(64usize, 1u64 << 20), (4000, 1u64 << 40), (20_000, 111_128_001_578_143_158)] {
        let bound = search_bound(n, g);
        let full = (n as u128 + 1) * (g as u128 + 1);
        assert!(bound < full, "the cut applies at N = {n}");
        let sigma = bound as f64 / SEARCH_SIGMAS;
        let mut worst = 0f64;
        for _ in 0..400 {
            let r = centered_r(&mut rng, n, g);
            let w: Vec<bool> = (0..=n).map(|i| i == 0 || rng.gen_bool(0.5)).collect();
            let rw: i128 = w.iter().zip(&r).filter(|(b, _)| **b).map(|(_, x)| *x as i128).sum();
            let t = rw - centered_c(&w, g);
            worst = worst.max(t.unsigned_abs() as f64 / sigma);
        }
        assert!(worst < 6.0, "N = {n}: an honest t at {worst:.2} sigma");
    }
    // tiny systems keep the whole range
    assert_eq!(search_bound(1, 1000), 2 * 1001);
    // generation one: about 1.23 million unknowns at TABLE4_G112's g, the range is cut by more than 2^6
    let (n, g) = (1_230_000usize, 111_128_001_578_143_158u64);
    assert!(search_bound(n, g) < ((n as u128 + 1) * (g as u128 + 1)) >> 6);
}
