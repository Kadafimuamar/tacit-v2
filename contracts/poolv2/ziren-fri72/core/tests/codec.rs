//! The guest's stdin wire format (`fri72_core::codec`): round trips, and every refusal: input that ends early, bytes
//! after the last spend, a count of 0 or above 256, a public word at or above the field modulus. The format is defined
//! in `fri72_core::codec` and exercised here natively, outside any zkVM guest.

mod common;

use fri72_core::codec::{decode_batch, encode_batch, encoded_len, DecodeError, HEADER_BYTES, SPEND_OVERHEAD_BYTES};
use fri72_core::{BatchContext, Spend};

/// The BLS12-381 scalar field modulus, big-endian.
const MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff,
    0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

fn ctx() -> BatchContext {
    BatchContext { chain_id: 31337, verifier_addr: [0x42; 20], pool_addr: [0x99; 20] }
}

fn words(seed: u8) -> [[u8; 32]; 8] {
    let mut w = [[0u8; 32]; 8];
    for (i, word) in w.iter_mut().enumerate() {
        for (k, b) in word.iter_mut().enumerate() {
            *b = seed.wrapping_mul(7).wrapping_add((i * 32 + k) as u8);
        }
        word[0] &= 0x3f; // below the modulus
    }
    w
}

#[test]
fn the_modulus_constant_is_the_fields() {
    use ark_ff::PrimeField;
    assert_eq!(format!("{:064X}", fri72_core::Fr::MODULUS).to_lowercase(), hex::encode(MODULUS));
}

#[test]
fn round_trips_packets_of_any_length() {
    let packets: Vec<Vec<u8>> = vec![vec![], vec![7], (0..=255).collect(), vec![0xab; 120_044], vec![1, 2, 3]];
    let spends: Vec<Spend> = packets.iter().enumerate().map(|(i, p)| Spend { pub_words: words(i as u8), packet: p }).collect();
    let bytes = encode_batch(&ctx(), &spends);
    assert_eq!(bytes.len(), encoded_len(&spends));
    assert_eq!(bytes.len(), HEADER_BYTES + packets.iter().map(|p| SPEND_OVERHEAD_BYTES + p.len()).sum::<usize>());

    let (decoded_ctx, decoded) = decode_batch(&bytes).expect("round trip");
    assert_eq!(decoded_ctx.chain_id, 31337);
    assert_eq!(decoded_ctx.verifier_addr, [0x42; 20]);
    assert_eq!(decoded_ctx.pool_addr, [0x99; 20]);
    assert_eq!(decoded, spends);
    assert_eq!(encode_batch(&decoded_ctx, &decoded), bytes);
}

#[test]
fn the_layout_is_the_documented_one() {
    let packet = [0xaa, 0xbb, 0xcc];
    let bytes = encode_batch(
        &BatchContext { chain_id: 0x0102030405060708, verifier_addr: [0x11; 20], pool_addr: [0x22; 20] },
        &[Spend { pub_words: words(1), packet: &packet }],
    );
    let mut expected = vec![0x11; 20];
    expected.extend_from_slice(&[0x22; 20]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected.extend_from_slice(&[0, 0, 0, 1]);
    expected.extend_from_slice(&words(1).concat());
    expected.extend_from_slice(&[0, 0, 0, 3]);
    expected.extend_from_slice(&packet);
    assert_eq!(bytes, expected);
}

#[test]
fn a_real_batch_round_trips_and_proves_to_the_same_id() {
    let jobs: Vec<common::Job> = (0..3).map(common::job).collect();
    let spends: Vec<Spend> = jobs.iter().map(|j| Spend { pub_words: j.pub_words, packet: &j.packet }).collect();
    let direct = fri72_core::prove_batch(&ctx(), &spends).expect("real packets");
    let bytes = encode_batch(&ctx(), &spends);
    let (ctx2, spends2) = decode_batch(&bytes).unwrap();
    let via_codec = fri72_core::prove_batch(&ctx2, &spends2).expect("decoded real packets");
    assert_eq!(direct.id, via_codec.id);
    assert_eq!(direct.root, via_codec.root);
    assert_eq!(direct.leaves, via_codec.leaves);
}

#[test]
fn input_that_ends_early_is_refused_at_every_length() {
    let packets = [vec![5u8; 40], vec![6u8; 3]];
    let spends: Vec<Spend> = packets.iter().map(|p| Spend { pub_words: words(3), packet: p }).collect();
    let bytes = encode_batch(&ctx(), &spends);
    decode_batch(&bytes).expect("exact length decodes");
    for len in 0..bytes.len() {
        assert_eq!(decode_batch(&bytes[..len]).unwrap_err(), DecodeError::Truncated, "cut to {len} bytes");
    }
}

#[test]
fn a_packet_length_past_the_end_is_refused() {
    let packet = [9u8; 10];
    let mut bytes = encode_batch(&ctx(), &[Spend { pub_words: words(4), packet: &packet }]);
    let at = HEADER_BYTES + 256;
    for len in [11u32, 12, 1 << 20, u32::MAX] {
        bytes[at..at + 4].copy_from_slice(&len.to_be_bytes());
        assert_eq!(decode_batch(&bytes).unwrap_err(), DecodeError::Truncated);
    }
    bytes[at..at + 4].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(decode_batch(&bytes).unwrap_err(), DecodeError::TrailingBytes);
}

#[test]
fn bytes_after_the_last_spend_are_refused() {
    let packet = [1u8; 100];
    let mut bytes = encode_batch(&ctx(), &[Spend { pub_words: words(5), packet: &packet }]);
    decode_batch(&bytes).expect("exact length decodes");
    bytes.push(0);
    assert_eq!(decode_batch(&bytes).unwrap_err(), DecodeError::TrailingBytes);
}

#[test]
fn an_empty_batch_and_more_than_256_spends_are_refused() {
    let header = |count: u32| {
        let mut bytes = vec![0u8; 20 + 20 + 8];
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes
    };
    assert_eq!(decode_batch(&header(0)).unwrap_err(), DecodeError::BadCount);
    assert_eq!(decode_batch(&header(257)).unwrap_err(), DecodeError::BadCount);
    assert_eq!(decode_batch(&header(u32::MAX)).unwrap_err(), DecodeError::BadCount);

    // 256 spends decode, 257 do not (empty packets: the codec does not judge a packet).
    let spends = vec![Spend { pub_words: words(6), packet: &[] }; 257];
    let full = encode_batch(&ctx(), &spends[..256]);
    let (_, decoded) = decode_batch(&full).expect("256 spends");
    assert_eq!(decoded.len(), 256);
    assert_eq!(decode_batch(&encode_batch(&ctx(), &spends)).unwrap_err(), DecodeError::BadCount);
}

#[test]
fn a_public_word_at_or_above_the_modulus_is_refused() {
    let packet = [1u8; 8];
    let good = encode_batch(&ctx(), &[Spend { pub_words: words(7), packet: &packet }, Spend { pub_words: words(8), packet: &packet }]);
    let mut below = MODULUS;
    below[31] -= 1;
    let mut above = MODULUS;
    above[31] += 1;
    let second_spend = HEADER_BYTES + SPEND_OVERHEAD_BYTES + packet.len();
    for spend_at in [HEADER_BYTES, second_spend] {
        for word in 0..8 {
            let at = spend_at + 32 * word;
            for bad in [MODULUS, above, [0xff; 32]] {
                let mut bytes = good.clone();
                bytes[at..at + 32].copy_from_slice(&bad);
                assert_eq!(decode_batch(&bytes).unwrap_err(), DecodeError::NotAField, "word {word} at {at}");
            }
            let mut bytes = good.clone();
            bytes[at..at + 32].copy_from_slice(&below);
            let (_, spends) = decode_batch(&bytes).expect("the modulus minus one is a field element");
            assert!(spends.iter().any(|s| s.pub_words[word] == below));
        }
    }
}
