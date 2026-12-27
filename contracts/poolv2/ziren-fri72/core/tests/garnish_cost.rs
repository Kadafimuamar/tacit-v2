//! What one garnish verification costs, counted natively, for an estimate of the batch program's zkVM cost; and the
//! size of the batch program's input. Needs the cargo feature `count`:
//!
//!     cargo test --features count --test garnish_cost -- --nocapture
#![cfg(feature = "count")]

mod common;

use fri72_core::codec::{encoded_len, HEADER_BYTES, SPEND_OVERHEAD_BYTES};
use fri72_core::garnish::{count, verify, MAX_PACKET_BYTES};
use fri72_core::Spend;

/// Bytes of a packet before its Merkle siblings: 76 head words (three roots, 36 openings, three FRI roots, 33 tail
/// coefficients, the nonce) and 32 query blocks of 48 words.
const BEFORE_SIBLINGS: usize = 32 * (76 + 32 * 48);

#[test]
fn operation_counts_of_one_verification() {
    for job in (0..3).map(common::job) {
        let _ = count::take();
        verify(&job.pub_words, &job.packet).expect("a real packet");
        let c = count::take();
        let siblings = ((job.packet.len() - BEFORE_SIBLINGS) / 28) as u64;
        println!("{}: packet {} bytes, {siblings} siblings: {c:?}", job.name, job.packet.len());

        // Keccak: seven leaves per query (the fixed, witness, permutation and quotient leaves and three FRI leaves:
        // 5 + 2 + 1 + 2 + 2 + 2 + 1 permutations) and one 64-byte node per sibling the packet carries.
        assert_eq!(c.keccak_calls, 32 * 7 + siblings);
        assert_eq!(c.keccak_blocks, 32 * 15 + siblings);
        // SHA-256: the statement, 10 transcript steps, the two permutation challenges and 32 query indices.
        assert_eq!(c.sha256_calls, 44);
        assert_eq!(c.sha256_blocks, 125);
        // One inversion per public row (8) and one for all the query denominators; two exponentiations per query
        // (the point and its inverse; exponents below 2^18).
        assert_eq!(c.field_invs, 9);
        assert_eq!(c.exponentiations, 64);
        // 8 public words, 36 openings, 33 tail coefficients, 8 challenges and 32 * 48 leaf values decoded; three
        // carried values per query encoded.
        assert_eq!(c.field_decodes, 8 + 36 + 33 + 8 + 32 * 48);
        assert_eq!(c.field_encodes, 32 * 3);
        // The multiplications depend a little on the query indices (exponent bits, queried slots).
        assert!(c.field_muls > 6000 && c.field_muls < 7500, "{}", c.field_muls);
    }
    // The largest packet the program can accept carries 2585 siblings: 32 * 60 near the leaves and at most 95 through
    // each of the seven caches.
    assert_eq!(BEFORE_SIBLINGS + 28 * (32 * 60 + 7 * 95), MAX_PACKET_BYTES);
}

#[test]
fn size_of_the_batch_input() {
    let jobs: Vec<common::Job> = (0..3).map(common::job).collect();
    let spends: Vec<Spend> = jobs.iter().map(|j| Spend { pub_words: j.pub_words, packet: &j.packet }).collect();
    for n in 1..=3 {
        println!("batch of {n} real packets: {} bytes", encoded_len(&spends[..n]));
    }
    let mean = jobs.iter().map(|j| j.packet.len()).sum::<usize>() / jobs.len();
    for n in [16usize, 64, 256] {
        println!(
            "batch of {n}: {} bytes at the mean real packet ({mean} bytes), {} bytes at the largest packet ({MAX_PACKET_BYTES} bytes)",
            HEADER_BYTES + n * (SPEND_OVERHEAD_BYTES + mean),
            HEADER_BYTES + n * (SPEND_OVERHEAD_BYTES + MAX_PACKET_BYTES)
        );
    }
    assert_eq!(encoded_len(&spends), 52 + 3 * 260 + jobs.iter().map(|j| j.packet.len()).sum::<usize>());
}
