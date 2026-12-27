//! `check_burn_v2` (kind 2) against a real proof from a node. `fixtures/make2.sh` starts anvil, writes the kind 2 hash
//! redeem key into `redeemKeyOf[seed]` of an account with code, and saves `eth_getProof` and the block's state root. The
//! statement and the key in that script are made in Python from the layout in `taxis/STATEMENT-v2.md`, so the Rust
//! encoding here is checked against an independent one, not against itself.
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_trie::TrieAccount;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use taxis_gate_core::*;

/// the statement's tag is its first bytes; every other offset below follows its length
const TAG: usize = STATEMENT_TAG.len();
const VERSION: u16 = 1;
const HORIZON: u64 = 1_893_456_000; // 2030-01-01 00:00:00 UTC
/// the key `make2.sh` wrote, as Python computed it
const FIXTURE_KEY: &str = "0x76b1d2e2bb75ddf089bd793e50c720b5974f96a31a6f8799f79fc6284be73140";

/// the redeemer's private `r`
fn preimage() -> [u8; 32] {
    Sha256::digest(b"tacit-taxis gate test redeemer v2 secret").into()
}

struct Fixture {
    root: B256,
    chain: u64,
    pool: Address,
    seed: B256,
    w: BurnWitnessV2,
}

/// the proof parts of a fixture file, whichever kind it holds: (root, chain, pool, seed, account, account proof, storage proof, the slot's value)
type Parts = (B256, u64, Address, B256, TrieAccount, Vec<Bytes>, Vec<Bytes>, B256);

fn parts(json: &str) -> Parts {
    let j: serde_json::Value = serde_json::from_str(json).unwrap();
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let b256 = |v: &serde_json::Value| B256::from_str(&s(v)).unwrap();
    let u = |v: &serde_json::Value| U256::from_str(&s(v)).unwrap();
    let list = |v: &serde_json::Value| v.as_array().unwrap().iter().map(|x| Bytes::from_str(&s(x)).unwrap()).collect::<Vec<_>>();
    let p = &j["proof"];
    let seed = b256(&j["seed"]);
    let st = &p["storageProof"][0];
    assert_eq!(b256(&st["key"]), redeem_key_slot(seed), "the fixture proves the gate's slot");
    let account = TrieAccount {
        nonce: u64::from_str_radix(s(&p["nonce"]).trim_start_matches("0x"), 16).unwrap(),
        balance: u(&p["balance"]),
        storage_root: b256(&p["storageHash"]),
        code_hash: b256(&p["codeHash"]),
    };
    let value = B256::from(u(&st["value"]).to_be_bytes::<32>());
    (
        b256(&j["stateRoot"]),
        j["chainId"].as_u64().unwrap(),
        Address::from_str(&s(&j["pool"])).unwrap(),
        seed,
        account,
        list(&p["accountProof"]),
        list(&st["proof"]),
        value,
    )
}

fn fixture() -> Fixture {
    let json = include_str!("fixtures/burn2.json");
    let j: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(j["lockVersion"].as_u64().unwrap(), VERSION as u64);
    assert_eq!(j["horizon"].as_u64().unwrap(), HORIZON);
    let (root, chain, pool, seed, account, account_proof, storage_proof, redeem_key) = parts(json);
    // the key Python wrote is the key Rust makes from the same statement and `r`
    assert_eq!(redeem_key, B256::from_str(FIXTURE_KEY).unwrap());
    assert_eq!(redeem_key, redeem_key_v2(&statement_v2(chain, pool, seed, VERSION, HORIZON), &preimage()));
    Fixture { root, chain, pool, seed, w: BurnWitnessV2 { account, account_proof, storage_proof, redeem_key, preimage: preimage() } }
}

fn open(f: &Fixture) -> Result<Vec<u8>, Refused> {
    check_burn_v2(f.root, f.chain, f.pool, f.seed, VERSION, HORIZON, &f.w)
}

#[test]
fn a_versioned_burn_opens() {
    let f = fixture();
    let s = open(&f).expect("the burn is proven and its key is the hash");
    assert_eq!(s, statement_v2(f.chain, f.pool, f.seed, VERSION, HORIZON));
}

#[test]
fn the_statement_layout_is_pinned() {
    let pool = Address::from_str("0x5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9").unwrap();
    let s = statement_v2(31337, pool, B256::repeat_byte(0xab), 1, 1_893_456_000);
    assert_eq!(s.len(), TAG + 8 + 70, "the tag, kind and length, and 70 bytes of parameters");
    assert_eq!(&s[..TAG], b"tacit-taxis-statement-v2");
    assert_eq!(&s[TAG..TAG + 8], &[2, 0, 0, 0, 70, 0, 0, 0], "kind 2, 70 bytes");
    assert_eq!(&s[TAG + 8..TAG + 16], &31337u64.to_le_bytes());
    assert_eq!(&s[TAG + 16..TAG + 36], pool.as_slice());
    assert_eq!(&s[TAG + 36..TAG + 68], &[0xab; 32]);
    assert_eq!(&s[TAG + 68..TAG + 70], &1u16.to_le_bytes(), "the lock version");
    assert_eq!(&s[TAG + 70..], &1_893_456_000u64.to_le_bytes(), "the horizon");
}

/// the statement and the key as bytes: the same two known answers `TaxisWeGateV2.t.sol` pins in Solidity, computed apart
/// in Python from the layout in `taxis/STATEMENT-v2.md`, so that the two languages and the spec meet in one string
#[test]
fn the_statement_and_the_key_have_known_answers() {
    let pool = Address::from_str("0x5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9").unwrap();
    let s = statement_v2(31337, pool, B256::repeat_byte(0xab), 1, 1_893_456_000);
    let want_s = "74616369742d74617869732d73746174656d656e742d76320200000046000000697a0000000000005991a2df15a8f6a256d3ec51e99254cd3fb576a9abababababababababababababababababababababababababababababababab010080d8db7000000000";
    assert_eq!(alloy_primitives::hex::encode(&s), want_s, "kind 2's statement S");
    let k = redeem_key_v2(&s, &[3u8; 32]);
    assert_eq!(
        alloy_primitives::hex::encode(k.0),
        "da0b452199d955737b44617c64e946cbd16d65da82c5138067379fa792fd6f14",
        "sha256(tag, S, r) for r = 0x03 repeated"
    );
}

#[test]
fn the_key_is_the_tagged_hash_of_the_statement_and_r() {
    let s = statement_v2(31337, Address::repeat_byte(7), B256::repeat_byte(1), 1, 99);
    let r = [3u8; 32];
    let want: [u8; 32] = Sha256::new().chain_update(b"tacit-taxis/redeem/v2").chain_update(&s).chain_update(r).finalize().into();
    assert_eq!(redeem_key_v2(&s, &r).0, want);
    assert_ne!(redeem_key_v2(&s, &[4u8; 32]), redeem_key_v2(&s, &r), "another r, another key");
}

#[test]
fn another_preimage_is_refused() {
    let mut f = fixture();
    f.w.preimage = [0u8; 32];
    assert_eq!(open(&f), Err(Refused::Preimage));
    f.w.preimage[0] ^= 1;
    assert_eq!(open(&f), Err(Refused::Preimage));
}

#[test]
fn the_version_the_horizon_and_the_chain_are_in_the_key() {
    let f = fixture();
    // the redeemer cannot open the lock while naming another version, another horizon or another chain: the statement
    // changes, and so does the key it hashes to
    assert_eq!(check_burn_v2(f.root, f.chain, f.pool, f.seed, VERSION + 1, HORIZON, &f.w), Err(Refused::Preimage));
    assert_eq!(check_burn_v2(f.root, f.chain, f.pool, f.seed, VERSION, HORIZON + 1, &f.w), Err(Refused::Preimage));
    assert_eq!(check_burn_v2(f.root, f.chain + 1, f.pool, f.seed, VERSION, HORIZON, &f.w), Err(Refused::Preimage));
}

#[test]
fn a_key_made_for_another_lock_is_no_key_for_this_one() {
    let mut f = fixture();
    // the same r, but for a statement of another seed: a different key, and the proof does not hold it in the slot
    let other = redeem_key_v2(&statement_v2(f.chain, f.pool, B256::repeat_byte(9), VERSION, HORIZON), &preimage());
    assert_ne!(other, f.w.redeem_key);
    f.w.redeem_key = other;
    assert_eq!(open(&f), Err(Refused::Storage));
}

#[test]
fn another_root_seed_or_pool_is_refused() {
    let f = fixture();
    assert_eq!(check_burn_v2(B256::repeat_byte(1), f.chain, f.pool, f.seed, VERSION, HORIZON, &f.w), Err(Refused::Account));
    assert_eq!(check_burn_v2(f.root, f.chain, Address::repeat_byte(3), f.seed, VERSION, HORIZON, &f.w), Err(Refused::Account));
    // its slot is empty: the proof of the real slot does not prove it
    assert_eq!(check_burn_v2(f.root, f.chain, f.pool, B256::repeat_byte(2), VERSION, HORIZON, &f.w), Err(Refused::Storage));
}

#[test]
fn an_empty_slot_is_no_burn() {
    let mut f = fixture();
    f.w.redeem_key = B256::ZERO;
    assert_eq!(open(&f), Err(Refused::NoBurn));
}

#[test]
fn a_kind_1_burn_does_not_open_a_kind_2_lock() {
    // the kind 1 fixture's slot holds a BIP-340 key, not a hash: whatever r the redeemer shows, it is no preimage
    let (root, chain, pool, seed, account, account_proof, storage_proof, schnorr_key) = parts(include_str!("fixtures/burn.json"));
    let w = BurnWitnessV2 { account, account_proof, storage_proof, redeem_key: schnorr_key, preimage: preimage() };
    assert_eq!(check_burn_v2(root, chain, pool, seed, VERSION, HORIZON, &w), Err(Refused::Preimage));
}

#[test]
fn a_kind_2_burn_does_not_open_a_kind_1_lock() {
    // the kind 2 slot holds a hash: there is no signature by it over the kind 1 statement, so kind 1's check refuses
    let f = fixture();
    let w = BurnWitness {
        account: f.w.account,
        account_proof: f.w.account_proof.clone(),
        storage_proof: f.w.storage_proof.clone(),
        redeem_key: f.w.redeem_key,
        signature: [0u8; 64],
    };
    assert_eq!(check_burn(f.root, f.chain, f.pool, f.seed, &w), Err(Refused::Signature));
}
