//! read an SP1 Groth16 proof on BLS12-381, and the key it is checked under.
//!
//! The key a lock is made for is the one the BLS12-381 ceremony `tacit-bls-phase2-wrap` sealed: gnark's compressed
//! `VerifyingKey` in `tools/bridge/ceremony/groth16_vk.bin` (`vk_from_gnark_bin`, `sealed_vk`, which refuses any file but
//! the one whose sha256 is `SEALED_VK_SHA256`). The key and the proof can also be read from `export` (gnark's tool, in
//! sp1's gnark-ffi) text, which is how a single-party test key is given (`vk_from_export`, `taxis --dev-key`), and how a
//! proof is given. The five public inputs come from the proof's JSON. A proof is also read from the 512 bytes the
//! on-chain verifier takes (`proof_from_eip2537`): that is how a file check's proof is given (`checked::check_proof`).
use crate::g16_bls::{Proof, Vk};
use ark_bls12_381::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use sha2::{Digest, Sha256};
use std::str::FromStr;

/// sha256 of `tools/bridge/ceremony/groth16_vk.bin`, the verifying key sealed by the BLS12-381 ceremony
/// `tacit-bls-phase2-wrap` (head index 31; the seal record `groth16_vk.bin.seal.json` and `SHA256SUMS` are beside the
/// file). Locks are made for this key, and `tests/sealed_key.rs` pins the file to it.
pub const SEALED_VK_SHA256: &str = "bee8798789a88ad622117d9732f976b22cb4518ca2effcbbdc3a447648c0d850";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The sealed key from the bytes of `groth16_vk.bin`: an error unless they are the file the ceremony sealed
/// (`SEALED_VK_SHA256`), so a lock is never made for another key by giving the wrong file.
pub fn sealed_vk(bytes: &[u8]) -> Result<Vk, String> {
    let digest = sha256_hex(bytes);
    if digest != SEALED_VK_SHA256 {
        return Err(format!("this is not the sealed verifying key: its sha256 is {digest}, the sealed key's is {SEALED_VK_SHA256}"));
    }
    vk_from_gnark_bin(bytes)
}

/// The key of gnark's `groth16.VerifyingKey.WriteTo` (the compressed encoding), as the ceremony writes it: alpha1, beta1,
/// beta2, gamma2, delta1, delta2, then a big-endian u32 count and that many `K` points (six: SP1's wrap circuit has five
/// public inputs), then two u32 zeros (no committed public inputs, no commitment keys), and nothing after. Every point
/// must be in its compressed form, finite, on the curve and in the prime-order subgroup, and delta and beta must differ
/// from gamma (a key whose delta is still gamma has had no phase-2 contribution). `beta1` and `delta1` are read and
/// checked and then dropped: the verifier does not use them.
pub fn vk_from_gnark_bin(bytes: &[u8]) -> Result<Vk, String> {
    fn point<T: CanonicalDeserialize + AffineRepr>(r: &mut &[u8], what: &str) -> Result<T, String> {
        let p = T::deserialize_compressed(&mut *r).map_err(|e| format!("{what}: {e}"))?;
        if p.is_zero() {
            return Err(format!("{what}: the point at infinity"));
        }
        Ok(p)
    }
    fn word(r: &mut &[u8], what: &str) -> Result<u32, String> {
        let (head, rest) = r.split_at_checked(4).ok_or_else(|| format!("{what}: the key is too short"))?;
        *r = rest;
        Ok(u32::from_be_bytes(head.try_into().expect("four bytes")))
    }
    let mut r = bytes;
    let alpha: G1Affine = point(&mut r, "alpha1")?;
    let _beta1: G1Affine = point(&mut r, "beta1")?;
    let beta: G2Affine = point(&mut r, "beta2")?;
    let gamma: G2Affine = point(&mut r, "gamma2")?;
    let _delta1: G1Affine = point(&mut r, "delta1")?;
    let delta: G2Affine = point(&mut r, "delta2")?;
    let n = word(&mut r, "the number of K points")?;
    if n != 6 {
        return Err(format!("{n} points in K: SP1's wrap circuit has five public inputs, so six"));
    }
    let mut ic = Vec::new();
    for i in 0..6 {
        ic.push(point::<G1Affine>(&mut r, &format!("K[{i}]"))?);
    }
    for what in ["the committed public inputs", "the commitment keys"] {
        if word(&mut r, what)? != 0 {
            return Err(format!("the key lists {what}: not a plain Groth16 key"));
        }
    }
    if !r.is_empty() {
        return Err(format!("{} bytes after the key", r.len()));
    }
    if delta == gamma || beta == gamma {
        return Err("not a finished ceremony key: delta or beta is still gamma".into());
    }
    Ok(Vk { alpha, beta, gamma, delta, ic })
}

/// Which verifying key a command works with, chosen by its flags: `--vk-bin <groth16_vk.bin>` is the ceremony's sealed key
/// (the file's sha256 is checked, `sealed_vk`), and `--dev-key` is the key an `export` text carries, a single-party key
/// for tests only. A command with neither flag is refused, so a lock is never made for a key by default.
#[derive(Clone, Debug, PartialEq)]
pub enum KeyChoice {
    Sealed(Vk),
    Dev,
}

/// the key flag among `args`, and the other arguments. An error if there is none, or both, or the file is not the sealed key.
pub fn split_key_flag(args: &[String]) -> Result<(KeyChoice, Vec<String>), String> {
    let vk_at = args.iter().position(|a| a == "--vk-bin");
    let dev = args.iter().any(|a| a == "--dev-key");
    match (vk_at, dev) {
        (Some(_), true) => Err("--vk-bin and --dev-key name two keys: use one".into()),
        (None, false) => Err("which key? A lock is made for the ceremony's sealed key: pass --vk-bin <groth16_vk.bin> (tools/bridge/ceremony/groth16_vk.bin). \
             --dev-key takes the key from the export file instead, a single-party key for tests only"
            .into()),
        (Some(at), false) => {
            let path = args.get(at + 1).ok_or("--vk-bin takes the path of groth16_vk.bin")?;
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let vk = sealed_vk(&bytes).map_err(|e| format!("{path}: {e}"))?;
            let rest = args.iter().enumerate().filter(|(i, _)| *i != at && *i != at + 1).map(|(_, a)| a.clone()).collect();
            Ok((KeyChoice::Sealed(vk), rest))
        }
        (None, true) => Ok((KeyChoice::Dev, args.iter().filter(|a| *a != "--dev-key").cloned().collect())),
    }
}

impl KeyChoice {
    pub fn is_dev(&self) -> bool {
        matches!(self, KeyChoice::Dev)
    }

    /// The key to work with. The sealed key is the sealed key; if an `export` text is given as well (a proof's), it has to
    /// carry that key too, or its proof was made under another one and is refused here. A dev key is the export's.
    pub fn vk(&self, export: Option<&str>) -> Result<Vk, String> {
        match (self, export) {
            (KeyChoice::Sealed(vk), None) => Ok(vk.clone()),
            (KeyChoice::Sealed(vk), Some(text)) => {
                if &vk_from_export(text) != vk {
                    return Err("the export file carries another key than the sealed one: its proof is not made under it".into());
                }
                Ok(vk.clone())
            }
            (KeyChoice::Dev, Some(text)) => Ok(vk_from_export(text)),
            (KeyChoice::Dev, None) => Err("--dev-key takes its key from the export file".into()),
        }
    }
}

fn fq(s: &str) -> Fq {
    Fq::from_str(s).ok().unwrap_or_else(|| panic!("not a field element: {s}"))
}

/// the decimal numbers of the first line starting with `name`, the `n`-th such line
fn numbers<'a>(text: &'a str, name: &str, n: usize) -> Vec<&'a str> {
    let line = text
        .lines()
        .filter(|l| l.split_whitespace().next() == Some(name))
        .nth(n)
        .unwrap_or_else(|| panic!("no {name} line {n}"));
    line.split_whitespace().skip(1).collect()
}

/// on the curve and in the right subgroup, or a panic
fn g1(v: &[&str]) -> G1Affine {
    assert_eq!(v.len(), 2, "a G1 point has two coordinates");
    let p = G1Affine::new(fq(v[0]), fq(v[1]));
    assert!(p.is_in_correct_subgroup_assuming_on_curve(), "G1 point outside its subgroup");
    p
}
fn g2(v: &[&str]) -> G2Affine {
    assert_eq!(v.len(), 4, "a G2 point has four coordinates");
    let p = G2Affine::new(Fq2::new(fq(v[0]), fq(v[1])), Fq2::new(fq(v[2]), fq(v[3])));
    assert!(p.is_in_correct_subgroup_assuming_on_curve(), "G2 point outside its subgroup");
    p
}

/// the key: five public inputs, so six `ic` points
pub fn vk_from_export(text: &str) -> Vk {
    let ic: Vec<G1Affine> = (0..).map_while(|i| text.lines().filter(|l| l.split_whitespace().next() == Some("ic")).nth(i)).map(|l| g1(&l.split_whitespace().skip(1).collect::<Vec<_>>())).collect();
    assert_eq!(ic.len(), 6, "SP1's verifier has five public inputs");
    Vk {
        alpha: g1(&numbers(text, "alpha", 0)),
        beta: g2(&numbers(text, "beta", 0)),
        gamma: g2(&numbers(text, "gamma", 0)),
        delta: g2(&numbers(text, "delta", 0)),
        ic,
    }
}

pub fn proof_from_export(text: &str) -> Proof {
    Proof { a: g1(&numbers(text, "a", 0)), b: g2(&numbers(text, "b", 0)), c: g1(&numbers(text, "c", 0)) }
}

/// A proof from the 512 bytes the on-chain verifier of the same key takes (`BridgeSP1Verifier`, EIP-2537's encoding): A
/// (G1), B (G2: x.c0, x.c1, y.c0, y.c1) and C (G1), each coordinate a 64-byte big-endian word whose first 16 bytes are
/// zero and whose value is below the base field's modulus. Every point has to be on its curve and in its prime-order
/// subgroup, so none is the point at infinity (which this encoding writes as zeros). An error, never a panic, for
/// anything else: these are bytes another party hands over (`checked::check_proof`).
pub fn proof_from_eip2537(bytes: &[u8]) -> Result<Proof, String> {
    if bytes.len() != 512 { return Err(format!("a proof is 512 bytes (A, B and C as EIP-2537 writes them), this one has {}", bytes.len())); }
    let word = |i: usize| {
        let w = &bytes[64 * i..64 * i + 64];
        let x = Fq::from_be_bytes_mod_order(&w[16..]);
        if w[..16].iter().any(|b| *b != 0) || x.into_bigint().to_bytes_be() != w[16..] { return Err(format!("word {i} of the proof is not a field element")); }
        Ok(x)
    };
    let a = G1Affine::new_unchecked(word(0)?, word(1)?);
    let b = G2Affine::new_unchecked(Fq2::new(word(2)?, word(3)?), Fq2::new(word(4)?, word(5)?));
    let c = G1Affine::new_unchecked(word(6)?, word(7)?);
    if !a.is_on_curve() || !a.is_in_correct_subgroup_assuming_on_curve() { return Err("the proof's A is not a point of G1".into()); }
    if !b.is_on_curve() || !b.is_in_correct_subgroup_assuming_on_curve() { return Err("the proof's B is not a point of G2".into()); }
    if !c.is_on_curve() || !c.is_in_correct_subgroup_assuming_on_curve() { return Err("the proof's C is not a point of G1".into()); }
    Ok(Proof { a, b, c })
}

/// the five public inputs, which fix what a lock encrypts to: the `public_inputs` member of the proof's JSON, which
/// must be an array of exactly five decimal strings. Anything else is a panic, not a shorter or shifted list: the
/// inputs are what a lock is encrypted to, so a misread one makes a lock nobody can open.
pub fn public_from_json(json: &str) -> Vec<Fr> {
    try_public_from_json(json).unwrap_or_else(|e| panic!("{e}"))
}

/// `public_from_json` with an error in place of each panic, for a command reading a file it was given
pub fn try_public_from_json(json: &str) -> Result<Vec<Fr>, String> {
    let key = "\"public_inputs\"";
    let after = &json[json.find(key).ok_or("no public_inputs")? + key.len()..];
    let after = after.trim_start().strip_prefix(':').ok_or("public_inputs is not followed by ':'")?.trim_start();
    let list = after.strip_prefix('[').ok_or("public_inputs is not an array")?;
    let list = &list[..list.find(']').ok_or("public_inputs array is not closed")?];
    let inputs: Vec<Fr> = list
        .split(',')
        .map(|x| {
            let x = x.trim().trim_matches('"');
            if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) { return Err(format!("public input is not a decimal number: {x:?}")); }
            let f = Fr::from_str(x).map_err(|_| format!("public input is not a field element: {x}"))?;
            if f.into_bigint().to_string() != x { return Err(format!("public input is not canonical: {x}")); }
            Ok(f)
        })
        .collect::<Result<_, String>>()?;
    if inputs.len() != 5 { return Err(format!("SP1's verifier has five public inputs, this statement has {}", inputs.len())); }
    Ok(inputs)
}

#[cfg(test)]
mod tests {
    use super::public_from_json;
    const R: &str = "52435875175126190479447740508185965837690552500527637822603658699938581184513";

    fn json(first: &str) -> String {
        format!("{{\"public_inputs\": [\"{first}\", \"1\", \"2\", \"3\", \"4\"]}}")
    }

    #[test]
    fn a_canonical_input_is_read() {
        assert_eq!(public_from_json(&json("25")).len(), 5);
        assert_eq!(public_from_json(&json("0")).len(), 5);
    }

    #[test]
    #[should_panic]
    fn input_case_one() {
        public_from_json(&json(R));
    }

    #[test]
    #[should_panic]
    fn input_case_two() {
        public_from_json(&json("52435875175126190479447740508185965837690552500527637822603658699938581184538"));
    }
}
