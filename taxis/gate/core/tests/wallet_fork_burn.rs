//! `check_burn_v2` over a burn the wallet made on an anvil fork of Ethereum (tests/wallet-fork/exits-fork.mjs): the real
//! `TaxisSeatGate`, its storage as the adapter's `redeemCommit` left it, an `eth_getProof` of `redeemKeyOf[seed]` from that
//! node, and the `r` the wallet derives again from its root. Where `burn_v2.rs`'s fixture writes a key into slot 7 by hand,
//! this slot was written by the contract, so it also checks that the gate keeps the key where this program reads it.
//!
//! The file is the one that test writes (`burn.json`); the test passes without it, having checked nothing:
//!   WALLET_FORK_BURN=<file> cargo test --test wallet_fork_burn -- --nocapture
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_trie::TrieAccount;
use std::str::FromStr;
use taxis_gate_core::*;

struct Burn {
    root: B256,
    chain: u64,
    gate: Address,
    seed: B256,
    version: u16,
    horizon: u64,
    statement: Vec<u8>,
    account: TrieAccount,
    account_proof: Vec<Bytes>,
    storage_proof: Vec<Bytes>,
    key: B256,
    preimage: [u8; 32],
}

fn load() -> Option<Burn> {
    let path = std::env::var("WALLET_FORK_BURN").ok().filter(|p| !p.is_empty())?;
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).expect("the fork test's burn.json")).unwrap();
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let b256 = |v: &serde_json::Value| B256::from_str(&s(v)).unwrap();
    let u = |v: &serde_json::Value| U256::from_str(&s(v)).unwrap();
    let list = |v: &serde_json::Value| v.as_array().unwrap().iter().map(|x| Bytes::from_str(&s(x)).unwrap()).collect::<Vec<_>>();
    let p = &j["proof"];
    let seed = b256(&j["seed"]);
    let st = &p["storageProof"][0];
    assert_eq!(B256::from(u(&st["key"]).to_be_bytes::<32>()), redeem_key_slot(seed), "the node proved the slot this program reads");
    Some(Burn {
        root: b256(&j["stateRoot"]),
        chain: j["chainId"].as_u64().unwrap(),
        gate: Address::from_str(&s(&j["gate"])).unwrap(),
        seed,
        version: j["lockVersion"].as_u64().unwrap() as u16,
        horizon: j["horizon"].as_u64().unwrap(),
        statement: Bytes::from_str(&s(&j["statement"])).unwrap().to_vec(),
        account: TrieAccount {
            nonce: u64::from_str_radix(s(&p["nonce"]).trim_start_matches("0x"), 16).unwrap(),
            balance: u(&p["balance"]),
            storage_root: b256(&p["storageHash"]),
            code_hash: b256(&p["codeHash"]),
        },
        account_proof: list(&p["accountProof"]),
        storage_proof: list(&st["proof"]),
        key: B256::from(u(&st["value"]).to_be_bytes::<32>()),
        preimage: b256(&j["preimage"]).0,
    })
}

fn witness(b: &Burn, preimage: [u8; 32]) -> BurnWitnessV2 {
    BurnWitnessV2 {
        account: b.account,
        account_proof: b.account_proof.clone(),
        storage_proof: b.storage_proof.clone(),
        redeem_key: b.key,
        preimage,
    }
}

#[test]
fn the_wallets_burn_on_the_fork_opens_with_the_wallets_secret() {
    let Some(b) = load() else {
        eprintln!("wallet_fork_burn: WALLET_FORK_BURN names no file, nothing checked");
        return;
    };
    assert_eq!(b.chain, 1, "the fork is of Ethereum");
    // the statement the gate gave on chain (`gateValues(seed)`) is the one this program builds from the lock's parameters
    assert_eq!(statement_v2(b.chain, b.gate, b.seed, b.version, b.horizon), b.statement, "gateValues(seed) on the fork");
    // the key in the gate's storage is the hash of that statement and the wallet's r
    assert_eq!(redeem_key_v2(&b.statement, &b.preimage), b.key, "the key the burn recorded");
    let s = check_burn_v2(b.root, b.chain, b.gate, b.seed, b.version, b.horizon, &witness(&b, b.preimage))
        .expect("the burn is proven in the gate's storage and its key is the hash of the statement and r");
    assert_eq!(s, b.statement);

    // and nothing near it opens: another r, another chain, another lock, another gate
    let mut other = b.preimage;
    other[31] ^= 1;
    assert_eq!(check_burn_v2(b.root, b.chain, b.gate, b.seed, b.version, b.horizon, &witness(&b, other)), Err(Refused::Preimage));
    assert_eq!(
        check_burn_v2(b.root, b.chain + 1, b.gate, b.seed, b.version, b.horizon, &witness(&b, b.preimage)),
        Err(Refused::Preimage)
    );
    assert_eq!(
        check_burn_v2(b.root, b.chain, b.gate, B256::repeat_byte(2), b.version, b.horizon, &witness(&b, b.preimage)),
        Err(Refused::Storage)
    );
    assert_eq!(
        check_burn_v2(b.root, b.chain, Address::repeat_byte(3), b.seed, b.version, b.horizon, &witness(&b, b.preimage)),
        Err(Refused::Account)
    );
    println!(
        "wallet_fork_burn: the burn of seed {} at gate {} opens with the wallet's r (key {}); 4 near misses refused",
        b.seed, b.gate, b.key
    );
}
