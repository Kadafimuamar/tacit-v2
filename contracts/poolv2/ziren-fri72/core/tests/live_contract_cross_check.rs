//! Known-answer vectors captured from the deployed `Poseidon2Hasher.sol` (which forwards to
//! `Poseidon2Parts.sol`'s `Poseidon2H2`/`Poseidon2H3`/`Poseidon2Climb`) on a local anvil
//! instance, from `contracts/poolv2` (`forge create` with anvil's default account 0, chain id
//! 31337):
//!
//!   H2 = Poseidon2H2 @ 0x5FbDB2315678afecb367f032d93F642f64180aa3
//!   H3 = Poseidon2H3 @ 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
//!   CLIMB = Poseidon2Climb @ 0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9
//!   Poseidon2Hasher(H2, H3, CLIMB) @ 0x5FC8d32690cc91D4c39d9d3abcBD16989F875707
//!
//! then `cast call <hasher> "h2(uint256,uint256,uint256)(uint256)" <tag> <a> <b>` /
//! `"h3(uint256,uint256,uint256,uint256)(uint256)" <tag> <a> <b> <c>` /
//! `"zero(uint256)(uint256)" <level>` against that deployment. The contract is the ground truth
//! for this crate's Poseidon2 arithmetic (not the generic p2ref CLI); baking the resulting values
//! in as known-answer tests makes the check repeatable without anvil running at every
//! `cargo test`. To re-derive: redeploy the same three contracts plus `Poseidon2Hasher` on any
//! anvil instance and re-run the same `cast call`s — they are deterministic given the inputs.

use fri72_core::{h2, h3, zero};
use ark_ff::{BigInteger, PrimeField};

fn fr(x: &str) -> fri72_core::Fr {
    // Decimal literal -> field element (all vectors below are small enough to fit comfortably).
    fri72_core::fr_from_bytes_be(&{
        let n: num_from_decimal::U256 = x.parse().unwrap();
        n.to_be_bytes()
    })
    .unwrap()
}

// Minimal decimal-string -> 32-byte-be parser (std only; avoids pulling in a bignum crate just
// for test fixtures). All values here comfortably exceed u128, so this does base-10 long division
// into bytes.
mod num_from_decimal {
    use std::str::FromStr;

    pub struct U256(Vec<u8>); // big-endian, most-significant byte first, no leading-zero trim needed here

    impl FromStr for U256 {
        type Err = std::num::ParseIntError;
        fn from_str(s: &str) -> Result<Self, Self::Err> {
            let mut digits: Vec<u8> = Vec::new(); // big-endian base-256 accumulator
            for c in s.chars() {
                let d = c.to_digit(10).expect("decimal digit") as u32;
                // digits = digits * 10 + d
                let mut carry = d;
                for byte in digits.iter_mut().rev() {
                    let v = (*byte as u32) * 10 + carry;
                    *byte = (v & 0xff) as u8;
                    carry = v >> 8;
                }
                while carry > 0 {
                    digits.insert(0, (carry & 0xff) as u8);
                    carry >>= 8;
                }
            }
            Ok(U256(digits))
        }
    }

    impl U256 {
        pub fn to_be_bytes(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let n = self.0.len();
            assert!(n <= 32, "test vector too large");
            out[32 - n..].copy_from_slice(&self.0);
            out
        }
    }
}

#[test]
fn h2_matches_live_poseidon2hasher() {
    let cases: &[(u64, &str, &str, &str)] = &[
        (0, "0", "0", "31202369299210453853118652514339024750250616410545329153838160351392561585315"),
        (1, "5", "0", "1107151288656805235780307044006678947779302557056718075508978887976049168068"),
        (2, "10", "20", "30672214287355073013616098325659505983843096462099403805690526554730280799913"),
        (0, "111", "222", "23213867350690330145495834378067988607964661213477051445489952109545090329575"),
    ];
    for (tag, a, b, expected) in cases {
        let got = h2(fr(&tag.to_string()), fr(a), fr(b));
        assert_eq!(got, fr(expected), "h2({tag},{a},{b})");
    }
}

#[test]
fn h3_matches_live_poseidon2hasher() {
    let cases: &[(u64, &str, &str, &str, &str)] = &[
        (3, "7", "100", "12345", "7087626143056004698234314174676796212461950182761093346158797822465202805097"),
        (4, "5", "999", "3", "39872269773263428427046631269560137223840604426804292177502614219939263069229"),
        (3, "1", "2", "3", "2454272877311557130348622085750492279975859361783769382246038262381823621072"),
    ];
    for (tag, a, b, c, expected) in cases {
        let got = h3(fr(&tag.to_string()), fr(a), fr(b), fr(c));
        assert_eq!(got, fr(expected), "h3({tag},{a},{b},{c})");
    }
}

#[test]
fn profile_matches_cast_keccak() {
    // `cast keccak "Tacit/PoolV2/FRI72/v2"`.
    assert_eq!(fri72_core::PROFILE, "Tacit/PoolV2/FRI72/v2");
    assert_eq!(
        fri72_core::profile(),
        hex::decode("2c554ffbfaa8db1a58afb721c91bedc5558d536df085c905d66f0bf73012a1d0").unwrap().as_slice()
    );
}

#[test]
fn leaf_and_node_hash_match_cast_keccak() {
    // keccak256(abi.encodePacked(bytes1(0x00), [1,2,...,8])) via `cast keccak` on the literal
    // 257-byte packing.
    let words: [[u8; 32]; 8] = std::array::from_fn(|i| fri72_core::fr_to_bytes_be(&fr(&(i as u64 + 1).to_string())));
    let leaf = fri72_core::leaf_hash(&words);
    assert_eq!(leaf, *hex::decode("122e1349ea3e9453446bec196edd1dd6df01d088ed5ef49b4445f0bb4a39a2b2").unwrap().as_slice().first_chunk::<32>().unwrap());

    // keccak256(abi.encodePacked(bytes1(0x01), leaf, leaf)) via cast.
    let node = fri72_core::node_hash(&leaf, &leaf);
    assert_eq!(node, *hex::decode("334e1eca4b2d9d102400207e17160d095c6a2c33b3c2a45c6e1281abc4b5ab5f").unwrap().as_slice().first_chunk::<32>().unwrap());

    // fold() of two identical leaves is exactly node_hash(leaf, leaf) (odd-duplicate rule applied
    // to a width-2 level is a no-op; this just exercises fold's loop once).
    assert_eq!(fri72_core::fold(&[leaf, leaf]), node);
    // fold() of a single leaf is a no-op (DualMode.publish's loop never enters for n=1).
    assert_eq!(fri72_core::fold(&[leaf]), leaf);
}

#[test]
fn batch_id_matches_cast_abi_encode_keccak() {
    // keccak256(abi.encode(PROFILE, 1, 0x1234...7890, 0xABCD...ABCD, 3, bytes32(0x42))) via
    // `cast abi-encode` + `cast keccak`, PROFILE being `cast keccak "Tacit/PoolV2/FRI72/v2"`.
    let mut verifier_addr = [0u8; 20];
    hex::decode_to_slice("1234567890123456789012345678901234567890", &mut verifier_addr).unwrap();
    let mut pool_addr = [0u8; 20];
    hex::decode_to_slice("abcdefabcdefabcdefabcdefabcdefabcdefabcd", &mut pool_addr).unwrap();
    let mut root = [0u8; 32];
    root[31] = 0x42;
    let id = fri72_core::batch_id(&fri72_core::profile(), 1, &verifier_addr, &pool_addr, 3, &root);
    assert_eq!(
        id,
        *hex::decode("efe6772f80c7a25a2f4ec399b6a632991090650e6c9f2483d15cbf9289fe3988").unwrap().as_slice().first_chunk::<32>().unwrap()
    );
    // The same call under the witness program's profile (keccak of "Tacit/PoolV2/FRI72/v1") gave another id.
    let v1 = hex::decode("5f75fb01557067beb35bfca0e2c6747aebcdb4dcf1d99eda0a5d0c84e944368d").unwrap();
    let old = fri72_core::batch_id(v1.as_slice().first_chunk::<32>().unwrap(), 1, &verifier_addr, &pool_addr, 3, &root);
    assert_eq!(
        old,
        *hex::decode("e0d9aa1cdbd25f34f3359b5aca6f91c6a803f41c17b224a16cba304ed8f5596c").unwrap().as_slice().first_chunk::<32>().unwrap()
    );
    assert_ne!(id, old);
}

#[test]
fn zero_climb_matches_live_poseidon2hasher() {
    // zero(1) == h2(0,0,0); zero(2) == h2(0, zero(1), zero(1)) -- both confirmed against the live
    // contract's own zero(1)/zero(2) outputs.
    let z1 = fr("31202369299210453853118652514339024750250616410545329153838160351392561585315");
    let z2 = fr("10067988044762437026377669748410215941444060779154496739579127014443104132894");
    assert_eq!(zero(1), z1);
    assert_eq!(zero(2), z2);
    assert_eq!(zero(0), fr("0"));
    // Sanity: into_bigint round-trips for a nonzero value (exercises fr_to_bytes_be's padding path).
    assert!(!z1.into_bigint().is_zero());
}
