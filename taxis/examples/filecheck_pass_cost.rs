//! What a checker's pass over a share's file costs, measured on a slice: reading a compressed point (the square root),
//! the test that it is in its group, and its part of the weighted sum. One thread; the counts of a full-size file are
//! those of `tests/params.rs`. `cargo run --release --example filecheck_pass_cost [log2 of the slice]`
//!
//! The group test is priced two ways. Alone: the curve's own test, a point at a time. Together: sums of the points
//! under small coefficients the checker draws for itself, each sum then tested alone. A point off its group has a part
//! in the cofactor's group, of an order no smaller than the cofactor's smallest prime (3 for G1, 13 for G2: h1 = 3 *
//! 11^2 * 10177^2 * 859267^2 * 52437899^2, h2 = 13^2 * 23^2 * 2713 * 11953 * 262069 * a prime of 448 bits), so with
//! coefficients below that prime a sum hides it with chance at most one in the prime, and `ROUNDS` sums with chance
//! below 2^-64. The coins are the checker's own and drawn after it has the file, so a maker gets one try a file.
use ark_bls12_381::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{Field, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use std::time::Instant;

/// the full-size file's elements under Table 4 (n 4864, K1 152, K2 16, J 11, J' 8, 946,275 unknowns)
const G1_ELEMENTS: f64 = 290_648_792.0;
const G2_ELEMENTS: f64 = 182_088_784.0;
/// sums a group for the test together, and the additions a point takes in one: 3^-41 and 13^-18 are below 2^-64, and a
/// coefficient below the prime is zero one time in the prime
const ROUNDS: [(f64, f64); 2] = [(41.0, 2.0 / 3.0), (18.0, 12.0 / 13.0)];

fn per<T>(what: &str, n: usize, f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let out = f();
    let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    println!("  {what}: {us:.1} us an element");
    (out, us)
}

fn main() {
    let log: u32 = std::env::args().nth(1).map_or(15, |a| a.parse().expect("log2 of the slice"));
    let n = 1usize << log;
    let mut rng = ark_std::test_rng();
    // distinct points of the group: a random point plus multiples of another
    let (p1, q1) = (G1Projective::rand(&mut rng), G1Projective::rand(&mut rng));
    let g1: Vec<G1Affine> = G1Projective::normalize_batch(&(0..n).scan(p1, |acc, _| { *acc += q1; Some(*acc) }).collect::<Vec<_>>());
    let (p2, q2) = (G2Projective::rand(&mut rng), G2Projective::rand(&mut rng));
    let g2: Vec<G2Affine> = G2Projective::normalize_batch(&(0..n).scan(p2, |acc, _| { *acc += q2; Some(*acc) }).collect::<Vec<_>>());
    let bytes = |v: &dyn Fn(&mut Vec<u8>)| { let mut b = Vec::new(); v(&mut b); b };
    let b1 = bytes(&|b| for p in &g1 { p.serialize_compressed(&mut *b).unwrap(); });
    let b2 = bytes(&|b| for p in &g2 { p.serialize_compressed(&mut *b).unwrap(); });
    // the weights along a long list: powers of one field element (whole field elements)
    let sigma = Fr::rand(&mut rng);
    let k: Vec<Fr> = (0..n).scan(Fr::ONE, |acc, _| { let v = *acc; *acc *= sigma; Some(v) }).collect();

    println!("a slice of 2^{log} = {n} elements a group, one thread");
    println!("G1 ({} bytes an element):", b1.len() / n);
    let (r1, read1) = per("read (square root)", n, || b1.chunks(b1.len() / n).map(|c| G1Affine::deserialize_with_mode(c, Compress::Yes, Validate::No).unwrap()).collect::<Vec<_>>());
    assert!(r1 == g1);
    let (ok1, sub1) = per("in its group", n, || r1.iter().all(|p| p.is_in_correct_subgroup_assuming_on_curve()));
    assert!(ok1);
    let (m1, sum1) = per("weighted sum", n, || G1Projective::msm(&r1, &k).unwrap());
    assert!(m1 != G1Projective::generator());
    let (a1, add1) = per("one addition", n, || r1.iter().fold(G1Projective::generator(), |acc, p| acc + p));
    assert!(a1 != G1Projective::generator());
    println!("G2 ({} bytes an element):", b2.len() / n);
    let (r2, read2) = per("read (square root)", n, || b2.chunks(b2.len() / n).map(|c| G2Affine::deserialize_with_mode(c, Compress::Yes, Validate::No).unwrap()).collect::<Vec<_>>());
    assert!(r2 == g2);
    let (ok2, sub2) = per("in its group", n, || r2.iter().all(|p| p.is_in_correct_subgroup_assuming_on_curve()));
    assert!(ok2);
    let (m2, sum2) = per("weighted sum", n, || G2Projective::msm(&r2, &k).unwrap());
    assert!(m2 != G2Projective::generator());
    let (a2, add2) = per("one addition", n, || r2.iter().fold(G2Projective::generator(), |acc, p| acc + p));
    assert!(a2 != G2Projective::generator());

    let hours = |us: f64, count: f64| us * count / 3.6e9;
    let (tog1, tog2) = (ROUNDS[0].0 * ROUNDS[0].1 * add1, ROUNDS[1].0 * ROUNDS[1].1 * add2);
    println!("the group test together: G1 {tog1:.1} us an element ({} sums), G2 {tog2:.1} us ({} sums)", ROUNDS[0].0, ROUNDS[1].0);
    println!("a full-size file ({:.0} million G1, {:.0} million G2 elements), core-hours on this machine:", G1_ELEMENTS / 1e6, G2_ELEMENTS / 1e6);
    println!("  G1: read {:.1}, group alone {:.1} or together {:.1}, sum {:.1}", hours(read1, G1_ELEMENTS), hours(sub1, G1_ELEMENTS), hours(tog1, G1_ELEMENTS), hours(sum1, G1_ELEMENTS));
    println!("  G2: read {:.1}, group alone {:.1} or together {:.1}, sum {:.1}", hours(read2, G2_ELEMENTS), hours(sub2, G2_ELEMENTS), hours(tog2, G2_ELEMENTS), hours(sum2, G2_ELEMENTS));
    let all = |g1: f64, g2: f64| hours(read1 + g1 + sum1, G1_ELEMENTS) + hours(read2 + g2 + sum2, G2_ELEMENTS);
    println!("  all: {:.1} core-hours with each element tested alone, {:.1} tested together", all(sub1, sub2), all(tog1, tog2));
    println!("  (the long lists' sums are of this slice's length or longer, where a sum costs less an element)");
}
