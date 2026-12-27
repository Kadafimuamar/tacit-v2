//! `Burn::check`, the program's last step for either kind, against the real proofs from a node that the kind tests use
//! (`fixtures/burn.json`, kind 1, and `fixtures/burn2.json`, kind 2): each kind's burn opens its own kind's lock and no
//! other's, and the dispatch is the same call as the kind's own check.
use alloy_primitives::{Address, Bytes, B256, U256};
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use taxis_gate_core::*;

const VERSION: u16 = 1;
const HORIZON: u64 = 1_893_456_000; // 2030-01-01 00:00:00 UTC

/// the kind 1 redeemer's key, as `tests/burn.rs` has it
fn schnorr_secret() -> SigningKey {
    let d: [u8; 32] = Sha256::digest(b"tacit-taxis gate test redeemer").into();
    SigningKey::from_bytes(&d).unwrap()
}

/// the kind 2 redeemer's secret `r`, as `tests/burn_v2.rs` has it
fn preimage() -> [u8; 32] {
    Sha256::digest(b"tacit-taxis gate test redeemer v2 secret").into()
}

/// a fixture's proof of the pool's account and its slot, whichever kind it holds
struct Proof {
    root: B256,
    chain: u64,
    pool: Address,
    seed: B256,
    nonce: u64,
    balance: U256,
    storage_root: B256,
    code_hash: B256,
    account_proof: Vec<Bytes>,
    storage_proof: Vec<Bytes>,
    /// what the slot holds
    value: B256,
}

fn proof(json: &str) -> Proof {
    let j: serde_json::Value = serde_json::from_str(json).unwrap();
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let b256 = |v: &serde_json::Value| B256::from_str(&s(v)).unwrap();
    let u = |v: &serde_json::Value| U256::from_str(&s(v)).unwrap();
    let list = |v: &serde_json::Value| v.as_array().unwrap().iter().map(|x| Bytes::from_str(&s(x)).unwrap()).collect::<Vec<_>>();
    let p = &j["proof"];
    let seed = b256(&j["seed"]);
    let st = &p["storageProof"][0];
    assert_eq!(b256(&st["key"]), redeem_key_slot(seed), "the fixture proves the gate's slot");
    Proof {
        root: b256(&j["stateRoot"]),
        chain: j["chainId"].as_u64().unwrap(),
        pool: Address::from_str(&s(&j["pool"])).unwrap(),
        seed,
        nonce: u64::from_str_radix(s(&p["nonce"]).trim_start_matches("0x"), 16).unwrap(),
        balance: u(&p["balance"]),
        storage_root: b256(&p["storageHash"]),
        code_hash: b256(&p["codeHash"]),
        account_proof: list(&p["accountProof"]),
        storage_proof: list(&st["proof"]),
        value: B256::from(u(&st["value"]).to_be_bytes::<32>()),
    }
}

fn kind1_proof() -> Proof {
    proof(include_str!("fixtures/burn.json"))
}

fn kind2_proof() -> Proof {
    proof(include_str!("fixtures/burn2.json"))
}

/// a kind 1 input over a proof, signed by the fixture's key
fn v1(p: &Proof) -> BurnInput {
    let s = statement(p.chain, p.pool, p.seed);
    let sig = schnorr_secret().sign_prehash_with_aux_rand(&open_message(&s), &[9u8; 32]).unwrap();
    BurnInput {
        pool: p.pool,
        seed: p.seed,
        nonce: p.nonce,
        balance: p.balance,
        storage_root: p.storage_root,
        code_hash: p.code_hash,
        account_proof: p.account_proof.clone(),
        storage_proof: p.storage_proof.clone(),
        redeem_key: p.value,
        signature: sig.to_bytes().to_vec(),
    }
}

/// a kind 2 input over a proof, with the fixture's `r` and the version and horizon the fixture was made for
fn v2(p: &Proof) -> BurnInputV2 {
    BurnInputV2 {
        pool: p.pool,
        seed: p.seed,
        lock_version: VERSION,
        horizon: HORIZON,
        nonce: p.nonce,
        balance: p.balance,
        storage_root: p.storage_root,
        code_hash: p.code_hash,
        account_proof: p.account_proof.clone(),
        storage_proof: p.storage_proof.clone(),
        redeem_key: p.value,
        preimage: B256::from(preimage()),
    }
}

#[test]
fn a_kind_1_burn_opens_through_the_dispatch() {
    let p = kind1_proof();
    let b = v1(&p);
    let own = check_burn(p.root, p.chain, p.pool, p.seed, &b.witness().unwrap()).expect("kind 1's own check opens it");
    let burn = Burn::V1(b);
    assert_eq!(burn.check(p.root, p.chain), Ok(own.clone()));
    assert_eq!(own, statement(p.chain, p.pool, p.seed), "and the value it commits is kind 1's statement");
    assert_eq!((burn.pool(), burn.seed()), (p.pool, p.seed));
}

#[test]
fn a_kind_2_burn_opens_through_the_dispatch() {
    let p = kind2_proof();
    let b = v2(&p);
    let own = check_burn_v2(p.root, p.chain, p.pool, p.seed, VERSION, HORIZON, &b.witness()).expect("kind 2's own check opens it");
    let burn = Burn::V2(b);
    assert_eq!(burn.check(p.root, p.chain), Ok(own.clone()));
    assert_eq!(own, statement_v2(p.chain, p.pool, p.seed, VERSION, HORIZON), "and the value it commits is kind 2's statement");
    assert_eq!((burn.pool(), burn.seed()), (p.pool, p.seed));
}

#[test]
fn the_two_kinds_commit_different_statements() {
    let (p1, p2) = (kind1_proof(), kind2_proof());
    let s1 = Burn::V1(v1(&p1)).check(p1.root, p1.chain).unwrap();
    let s2 = Burn::V2(v2(&p2)).check(p2.root, p2.chain).unwrap();
    assert_eq!(&s1[..STATEMENT_TAG.len()], STATEMENT_TAG);
    assert_eq!(&s2[..STATEMENT_TAG.len()], STATEMENT_TAG);
    let kind = |s: &[u8]| u32::from_le_bytes(s[STATEMENT_TAG.len()..STATEMENT_TAG.len() + 4].try_into().unwrap());
    assert_eq!((kind(&s1), kind(&s2)), (KIND_BURN_PLAIN, KIND_BURN_VERSIONED));
    assert_ne!(s1.len(), s2.len());
}

#[test]
fn a_burn_of_one_kind_never_opens_a_lock_of_the_other() {
    // a kind 1 input over the kind 2 slot: the slot holds a hash, and no signature by it exists
    let p2 = kind2_proof();
    let mut b1 = v1(&p2);
    b1.signature = vec![0; 64];
    assert_eq!(Burn::V1(b1).check(p2.root, p2.chain), Err(Refused::Signature));
    // a kind 2 input over the kind 1 slot: the slot holds a BIP-340 key, which is no hash of anything the redeemer holds
    let p1 = kind1_proof();
    assert_eq!(Burn::V2(v2(&p1)).check(p1.root, p1.chain), Err(Refused::Preimage));
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused() {
    let p = kind1_proof();
    let mut b = v1(&p);
    b.signature.pop();
    assert_eq!(Burn::V1(b).check(p.root, p.chain), Err(Refused::Signature));
}

#[test]
fn another_chain_root_pool_or_seed_is_refused_by_either_kind() {
    let (p1, p2) = (kind1_proof(), kind2_proof());
    let (b1, b2) = (Burn::V1(v1(&p1)), Burn::V2(v2(&p2)));
    assert!(b1.check(p1.root, p1.chain + 1).is_err());
    assert!(b2.check(p2.root, p2.chain + 1).is_err());
    assert_eq!(b1.check(B256::ZERO, p1.chain), Err(Refused::Account));
    assert_eq!(b2.check(B256::ZERO, p2.chain), Err(Refused::Account));
    let mut other = v2(&p2);
    other.seed = B256::repeat_byte(0x55);
    assert!(Burn::V2(other).check(p2.root, p2.chain).is_err());
    let mut other = v1(&p1);
    other.pool = Address::repeat_byte(0x55);
    assert!(Burn::V1(other).check(p1.root, p1.chain).is_err());
}

#[test]
fn a_kind_2_burn_naming_another_version_or_horizon_is_refused() {
    let p = kind2_proof();
    let mut b = v2(&p);
    b.lock_version = VERSION + 1;
    assert_eq!(Burn::V2(b.clone()).check(p.root, p.chain), Err(Refused::Preimage));
    b.lock_version = VERSION;
    b.horizon = HORIZON + 1;
    assert_eq!(Burn::V2(b).check(p.root, p.chain), Err(Refused::Preimage));
}

#[test]
fn an_empty_slot_is_no_burn_for_either_kind() {
    let p1 = kind1_proof();
    let mut b1 = v1(&p1);
    b1.redeem_key = B256::ZERO;
    assert_eq!(Burn::V1(b1).check(p1.root, p1.chain), Err(Refused::NoBurn));
    let p2 = kind2_proof();
    let mut b2 = v2(&p2);
    b2.redeem_key = B256::ZERO;
    assert_eq!(Burn::V2(b2).check(p2.root, p2.chain), Err(Refused::NoBurn));
}

/// the guest reads what the host writes: both kinds survive the input encoding and still open (CBOR is the real one; the
/// derives are the same for JSON). Needs the feature the guest and the host build with: `cargo test --features serde`.
#[cfg(feature = "serde")]
#[test]
fn a_burn_survives_the_inputs_encoding() {
    let (p1, p2) = (kind1_proof(), kind2_proof());
    for (burn, root, chain) in [(Burn::V1(v1(&p1)), p1.root, p1.chain), (Burn::V2(v2(&p2)), p2.root, p2.chain)] {
        let bytes = serde_json::to_vec(&burn).unwrap();
        let back: Burn = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.check(root, chain), burn.check(root, chain));
        assert!(back.check(root, chain).is_ok());
    }
}
