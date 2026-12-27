//! `fri72_core::garnish::verify` on the real packets of `contracts/poolv2/test/fixtures/garnish/`: each verifies with
//! its public words, and the flips `test/FastGarnish.t.sol` makes against the on-chain program are refused here too.

mod common;

use fri72_core::garnish::{verify, Reject, MAX_PACKET_BYTES};

#[test]
fn every_real_packet_verifies_with_its_public_words() {
    let packets = common::all_packets();
    assert!(packets.len() >= 4);
    for p in &packets {
        assert!(p.packet.len() <= MAX_PACKET_BYTES);
        assert_eq!(verify(&p.pub_words, &p.packet), Ok(()), "{}", p.name);
    }
}

#[test]
fn a_packet_does_not_verify_with_the_public_words_of_another() {
    let (a, b) = (common::job(0), common::job(1));
    assert!(verify(&a.pub_words, &b.packet).is_err());
    assert!(verify(&b.pub_words, &a.packet).is_err());
}

/// The flips of `FastGarnishTest.test_realPacketsAcceptFlipsRefused`, at the same calldata offsets, and a trailing
/// byte: all refused. The Solidity test calls its last two offsets (`256 + 83 * 32 + 31` and `+ 20`) the grind nonce,
/// but the nonce is calldata word 83, which is packet word 75; those two offsets are in calldata word 91, a leaf value
/// of the first query. The nonce itself is flipped in the test below.
#[test]
fn flips_of_the_solidity_test_are_refused() {
    for j in 0..3 {
        let job = common::job(j);
        let input = common::calldata(&job);
        for at in [300, input.len() - 1, 31, 256 + 83 * 32 + 31, 256 + 83 * 32 + 20] {
            let mut flipped = input.clone();
            flipped[at] ^= 1;
            let (words, packet) = common::split(&flipped);
            assert!(verify(&words, packet).is_err(), "job {j} flip at {at}");
        }
        let mut longer = job.packet.clone();
        longer.push(0);
        assert_eq!(verify(&job.pub_words, &longer), Err(Reject::Length));
    }
}

/// The grind nonce is calldata word 83 (packet word 75): any other nonce below 2^64 fails the grind, and one at or
/// above 2^64 is refused as non-canonical before the grind is looked at.
#[test]
fn a_wrong_nonce_is_refused() {
    for j in 0..3 {
        let job = common::job(j);
        let nonce = (83 - 8) * 32;
        assert!(job.packet[nonce..nonce + 24].iter().all(|b| *b == 0), "the real nonce is below 2^64");
        let mut packet = job.packet.clone();
        packet[nonce + 31] ^= 1;
        assert_eq!(verify(&job.pub_words, &packet), Err(Reject::Grind));
        let mut packet = job.packet.clone();
        packet[nonce + 23] ^= 1;
        assert_eq!(verify(&job.pub_words, &packet), Err(Reject::NonCanonical));
    }
}

/// Three packets for job 0's public words that only a prover can make (`tests/garnish_variants.sh`): the honest
/// prover with one line changed. The real runtime refuses them with these codes (`tests/garnish_differential.rs`
/// replays its recorded answers); no edit of a real packet reaches the tail check or a root word that is wrong only in
/// its low four bytes.
#[test]
fn packets_of_a_cheating_prover_are_refused() {
    // Every opening is honest and the folded value misses a tail whose first coefficient was raised by one.
    let p = common::variant("bad-tail");
    assert_eq!(verify(&p.pub_words, &p.packet), Err(Reject::Tail));
    // The witness root word, then the second FRI root word, carries a set bit in its low four bytes; a 28-byte digest
    // is compared with the whole word.
    for (name, word) in [("root-low-byte", 0), ("fri-root-low-byte", 40)] {
        let p = common::variant(name);
        assert_ne!(p.packet[32 * word + 28..32 * word + 32], [0u8; 4], "{name}");
        assert_eq!(verify(&p.pub_words, &p.packet), Err(Reject::MerkleRoot), "{name}");
    }
}

#[test]
fn reject_codes_are_the_programs_numbers() {
    let codes = [
        (Reject::Length, 1),
        (Reject::InverseOfZero, 2),
        (Reject::Modexp, 3),
        (Reject::Sha256, 4),
        (Reject::NonCanonical, 5),
        (Reject::TraceDomain, 6),
        (Reject::Quotient, 7),
        (Reject::MerkleRoot, 8),
        (Reject::Tail, 10),
        (Reject::CachedNode, 11),
        (Reject::ZeroNode, 12),
        (Reject::Grind, 13),
    ];
    for (reject, code) in codes {
        assert_eq!(reject.code(), code);
    }
}

/// The spend relation as an oracle for the statement of the real packets: `tests/fixtures/garnish-jobs-witness.txt`
/// holds the witnesses the packets were proved from (`tests/garnish_jobs_witness.py`); the native relation
/// (`fri72_core::check_spend`, cargo feature `testing`) accepts each and derives exactly the eight public words the
/// packet verifies with.
#[test]
fn the_public_words_are_what_the_spend_relation_derives_from_the_jobs_witnesses() {
    use fri72_core::{check_spend, fr_to_bytes_be, Fr, InputNote, OutputNote, SpendWitness, DEPTH};
    use std::collections::HashMap;
    use std::str::FromStr;

    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/garnish-jobs-witness.txt"))
        .expect("tests/fixtures/garnish-jobs-witness.txt (written by tests/garnish_jobs_witness.py)");
    let mut jobs: Vec<HashMap<&str, Vec<&str>>> = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let mut fields = line.split(' ');
        let key = fields.next().unwrap();
        if key == "job" {
            assert_eq!(fields.next().unwrap().parse::<usize>().unwrap(), jobs.len());
            jobs.push(HashMap::new());
        } else {
            jobs.last_mut().expect("a field belongs to a job").insert(key, fields.collect());
        }
    }
    assert_eq!(jobs.len(), 3);

    let fr = |s: &str| Fr::from_str(s).expect("a field element in decimal");
    for (n, job) in jobs.iter().enumerate() {
        let one = |key: &str| job[key][0];
        let mut inputs = [None, None];
        let mut outputs = [None, None];
        for i in 0..2 {
            if job["nf"][i] != "0" {
                let mut path = [Fr::from(0u64); DEPTH];
                let words = &job[["inPath0", "inPath1"][i]];
                assert_eq!(words.len(), DEPTH);
                for (p, w) in path.iter_mut().zip(words) {
                    *p = fr(w);
                }
                inputs[i] = Some(InputNote {
                    nk: fr(job["inNk"][i]),
                    rho: fr(job["inRho"][i]),
                    v: job["inV"][i].parse().unwrap(),
                    index: job["inIndex"][i].parse().unwrap(),
                    path,
                });
            }
            if job["out"][i] != "0" {
                outputs[i] = Some(OutputNote { v: job["outV"][i].parse().unwrap(), inner: fr(job["outInner"][i]) });
            }
        }
        let witness = SpendWitness {
            root: fr(one("root")),
            asset: fr(one("asset")),
            public_out: one("publicOut").parse().unwrap(),
            ext_hash: fr(one("extHash")),
            inputs,
            outputs,
        };
        let public = check_spend(&witness).unwrap_or_else(|e| panic!("job {n}: the spend relation refuses the witness: {e:?}"));
        assert_eq!(public.nf, [fr(job["nf"][0]), fr(job["nf"][1])], "job {n} nullifiers");
        assert_eq!(public.out, [fr(job["out"][0]), fr(job["out"][1])], "job {n} outputs");
        let words: Vec<[u8; 32]> = public.to_words().iter().map(fr_to_bytes_be).collect();
        let real = common::job(n);
        assert_eq!(words, real.pub_words, "job {n}: the packet's public words");
        assert_eq!(verify(&real.pub_words, &real.packet), Ok(()));
    }
}
