//! Test vectors for the zk shrink stage contracts, from the c7e7058 fork's own code (copied into the fork as
//! `crates/prover/examples/zk_vectors.rs`, built with `--features zk`):
//!
//!   zk_vectors <out.json> [<program.elf> <committed digest hex>]
//!
//! Every value comes from the fork's implementations, never from a second copy: the Poseidon2 permutation and sponge
//! (`zkm_primitives::poseidon2_init`, `poseidon2_hash`: 8 full + 30 partial rounds, `RC_16_38_U32`), the quintic challenge
//! field (`InnerChallenge`, X^5 + X^2 - 1), the zk shrink transcript (`CompactChallenger<Keccak256Suite>`), and, with a program,
//! the zk shrink statement (`zk_shrink_statement_for_digest`) with its slot layout (`RecursionPublicValues`).
use std::borrow::BorrowMut;
use std::fmt::Write as _;

use p3_challenger::{CanObserve, CanSample, CanSampleBits, GrindingChallenger};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_symmetric::{Hash, Permutation};
use zkm_pcs::shrink::{CompactChallenger, Keccak256Suite};
use zkm_pcs::InnerChallenge;
use zkm_primitives::{poseidon2_hash, poseidon2_init, POSEIDON2_ROUNDS_F, POSEIDON2_ROUNDS_P, RC_16_38_U32};

type F = KoalaBear;
type E = InnerChallenge;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
    fn felt(&mut self) -> F {
        F::from_u32(self.next() % F::ORDER_U32)
    }
    fn ext(&mut self) -> E {
        E::from_basis_coefficients_fn(|_| self.felt())
    }
}

fn fs(v: &[F]) -> String {
    format!("[{}]", v.iter().map(|x| x.as_canonical_u32().to_string()).collect::<Vec<_>>().join(","))
}
fn es(e: &E) -> String {
    fs(e.as_basis_coefficients_slice())
}

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    anyhow::ensure!(a.len() == 1 || a.len() == 3, "zk_vectors <out.json> [<program.elf> <committed digest hex>]");
    let mut rng = Lcg(0x5eed_c7e7_058a_9eb9);
    let mut j = String::from("{");
    write!(j, "\"rounds_f\":{POSEIDON2_ROUNDS_F},\"rounds_p\":{POSEIDON2_ROUNDS_P},")?;
    write!(
        j,
        "\"rc\":[{}],",
        RC_16_38_U32.iter().map(|r| format!("[{}]", r.map(|x| x.to_string()).join(","))).collect::<Vec<_>>().join(",")
    )?;

    // permutation
    let perm = poseidon2_init();
    let mut perms = Vec::new();
    let mut inputs: Vec<[F; 16]> = vec![
        core::array::from_fn(|i| F::from_u32(i as u32)),
        [F::ZERO; 16],
        core::array::from_fn(|i| F::from_u32(F::ORDER_U32 - 1 - i as u32)),
    ];
    for _ in 0..8 {
        inputs.push(core::array::from_fn(|_| rng.felt()));
    }
    for input in inputs {
        let mut s = input;
        perm.permute_mut(&mut s);
        perms.push(format!("{{\"in\":{},\"out\":{}}}", fs(&input), fs(&s)));
    }
    write!(j, "\"perm\":[{}],", perms.join(","))?;

    // sponge
    let mut hashes = Vec::new();
    for n in (0..=20).chain([24, 49, 64]) {
        let input: Vec<F> = (0..n).map(|_| rng.felt()).collect();
        hashes.push(format!("{{\"in\":{},\"out\":{}}}", fs(&input), fs(&poseidon2_hash(input.clone()))));
    }
    write!(j, "\"hash\":[{}],", hashes.join(","))?;

    // quintic field
    let mut ext = Vec::new();
    for _ in 0..16 {
        let (x, y) = (rng.ext(), rng.ext());
        let s = rng.felt();
        ext.push(format!(
            "{{\"a\":{},\"b\":{},\"s\":{},\"add\":{},\"sub\":{},\"mul\":{},\"muls\":{},\"inv\":{}}}",
            es(&x),
            es(&y),
            s.as_canonical_u32(),
            es(&(x + y)),
            es(&(x - y)),
            es(&(x * y)),
            es(&(x * s)),
            es(&x.inverse())
        ));
    }
    write!(j, "\"ext\":[{}],", ext.join(","))?;

    // transcript: a script of observations and draws on the production challenger
    let mut ch = CompactChallenger::<Keccak256Suite>::new();
    let mut ops = Vec::new();
    for round in 0..40u32 {
        match rng.next() % 7 {
            0 | 1 => {
                let n = 1 + rng.next() % 40;
                let v: Vec<F> = (0..n).map(|_| rng.felt()).collect();
                for &x in &v {
                    ch.observe(x);
                }
                ops.push(format!("{{\"op\":\"of\",\"v\":{}}}", fs(&v)));
            }
            2 => {
                let mut h = [0u8; 32];
                for b in h.iter_mut() {
                    *b = rng.next() as u8;
                }
                ch.observe(Hash::<F, u8, 32>::from(h));
                ops.push(format!("{{\"op\":\"oh\",\"v\":\"{}\"}}", hex::encode(h)));
            }
            3 => {
                let x: F = ch.sample();
                ops.push(format!("{{\"op\":\"sf\",\"r\":{}}}", x.as_canonical_u32()));
            }
            4 => {
                let x: E = ch.sample();
                ops.push(format!("{{\"op\":\"se\",\"r\":{}}}", es(&x)));
            }
            5 => {
                let bits = (rng.next() % 33) as usize;
                let x = ch.sample_bits(bits);
                ops.push(format!("{{\"op\":\"sb\",\"bits\":{bits},\"r\":{x}}}"));
            }
            _ => {
                // grinding: a found witness passes, the next one up is checked too
                let bits = (round % 9) as usize;
                let w = ch.clone().grind(bits);
                let mut c2 = ch.clone();
                let bad = c2.check_witness(bits, w + F::ONE);
                let ok = ch.check_witness(bits, w);
                ops.push(format!(
                    "{{\"op\":\"pow\",\"bits\":{bits},\"w\":{},\"ok\":{ok},\"next_ok\":{bad}}}",
                    w.as_canonical_u32()
                ));
            }
        }
        let st = ch.export_state();
        ops.push(format!(
            "{{\"op\":\"state\",\"digest\":\"{}\",\"buffered\":\"{}\",\"words_left\":{}}}",
            hex::encode(st.digest),
            hex::encode(&st.buffered),
            st.words_left
        ));
    }
    write!(j, "\"transcript\":[{}]", ops.join(","))?;

    if a.len() == 3 {
        use zkm_prover::{components::DefaultProverComponents, HashableKey, ZKMProver};
        use zkm_recursion_core::air::{RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS};
        let prover = ZKMProver::<DefaultProverComponents>::uninitialized_with(Some(true));
        let (_, _, _, vk) = prover.setup(&std::fs::read(&a[1])?);
        let digest: [u8; 32] = hex::decode(a[2].trim_start_matches("0x"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("digest is not 32 bytes"))?;
        // slot layout: tag each field of a blank vector with distinct values and read back where they land
        let mut probe = [F::ZERO; RECURSIVE_PROOF_NUM_PV_ELTS];
        {
            let pv: &mut RecursionPublicValues<F> = probe.as_mut_slice().borrow_mut();
            for (i, w) in pv.committed_value_digest.iter_mut().enumerate() {
                for (k, l) in w.0.iter_mut().enumerate() {
                    *l = F::from_u32(1000 + 4 * i as u32 + k as u32);
                }
            }
            for (i, x) in pv.zkm_vk_digest.iter_mut().enumerate() {
                *x = F::from_u32(2000 + i as u32);
            }
            for (i, x) in pv.vk_root.iter_mut().enumerate() {
                *x = F::from_u32(3000 + i as u32);
            }
            for (i, x) in pv.digest.iter_mut().enumerate() {
                *x = F::from_u32(4000 + i as u32);
            }
            pv.exit_code = F::from_u32(5000);
            pv.is_complete = F::from_u32(6000);
            pv.contains_execution_shard = F::from_u32(7000);
        }
        let layout: Vec<String> = probe
            .iter()
            .enumerate()
            .filter(|(_, v)| v.as_canonical_u32() != 0)
            .map(|(i, v)| format!("[{i},{}]", v.as_canonical_u32()))
            .collect();
        let mut stmts = Vec::new();
        for d in [digest, [0u8; 32], [0xffu8; 32]] {
            stmts.push(format!(
                "{{\"digest\":\"{}\",\"pv\":{}}}",
                hex::encode(d),
                fs(&prover.zk_shrink_statement_for_digest(&vk, &d))
            ));
        }
        write!(
            j,
            ",\"num_pv\":{RECURSIVE_PROOF_NUM_PV_ELTS},\"pv_layout\":[{}],\"zkm_vk_digest\":{},\"vk_root\":{},\"statements\":[{}]",
            layout.join(","),
            fs(&vk.hash_koalabear()),
            fs(&prover.recursion_vk_root),
            stmts.join(",")
        )?;
    }
    j.push('}');
    std::fs::write(&a[0], j)?;
    eprintln!("wrote {}", a[0]);
    Ok(())
}
