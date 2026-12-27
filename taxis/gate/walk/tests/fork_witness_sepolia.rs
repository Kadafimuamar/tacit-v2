//! A fork witness against the real chain: Sepolia has run Gloas since epoch 353,024, so a witness made from its live
//! state (`../fork-witness.mjs`) must give exactly the Gloas this build pins, and the place the program reads `fork`
//! at (node 10 of depth 5) must be where a real Gloas state keeps it.
//!
//!   node ../fork-witness.mjs --state-url <checkpoint-sync URL> --beacon-url <beacon API URL> --out witness.json
//!   node fetch-witness-fixture.mjs witness.json /some/where/fork-witness-sepolia.json
//!   GATE_WITNESS_FIXTURE=/some/where/fork-witness-sepolia.json \
//!     cargo test --test fork_witness_sepolia -- --ignored --nocapture
//!
//! The fixture is `{ bootstrap, bootstrap_root, witness, now }`: the witness, and a bootstrap of an earlier
//! checkpoint in the sync period of the witness's signature, for the light-client store the witness is checked
//! against. The tests are `#[ignore]`d because the fixture is not in the tree.
#![cfg(feature = "sepolia")]

mod common;

use alloy_primitives::B256;
use helios_consensus_core::{
    apply_bootstrap, get_bits,
    types::{Bootstrap, LightClientHeader, LightClientStore},
    verify_bootstrap,
};
use serde_json::Value;
use taxis_gate_core::{branch_reaches, fork_in_gloas_state, fork_root, Gloas, LaterFork, FORK_DEPTH, FORK_INDEX};
use taxis_gate_walk::shared::{chain, learn_gloas, schedule, ForkWitness, S};

const VAR: &str = "GATE_WITNESS_FIXTURE";
const NAME: &str = "fork-witness-sepolia.json";

/// a light-client store at the fixture's bootstrap, checked as the walk checks its anchor
fn store(v: &Value) -> LightClientStore<S> {
    let b: Bootstrap<S> = serde_json::from_value(v["bootstrap"].clone()).expect("bootstrap");
    let root: B256 = v["bootstrap_root"].as_str().expect("bootstrap_root").parse().expect("bootstrap_root");
    verify_bootstrap(&b, root, &schedule(chain::GLOAS, &[], 0)).expect("the bootstrap");
    let mut store = LightClientStore::<S>::default();
    apply_bootstrap(&mut store, &b);
    store
}

/// the witness with its JSON changed by `change`
fn changed(v: &Value, change: impl FnOnce(&mut Value)) -> ForkWitness {
    let mut w = v["witness"].clone();
    change(&mut w);
    common::witness(&w)
}

#[test]
#[ignore = "needs the fixture fetch-witness-fixture.mjs saves (GATE_WITNESS_FIXTURE)"]
fn a_witness_from_the_live_chain_gives_the_gloas_this_build_pins() {
    let v = common::fixture(VAR, NAME);
    let (store, now) = (store(&v), common::now(&v));
    let w = common::witness(&v["witness"]);
    let header = w.update.attested_header();
    assert!(matches!(header, LightClientHeader::Gloas(_)), "the witness's header is a Gloas header");
    let bits = &w.update.sync_aggregate().sync_committee_bits;
    println!(
        "store: finalized slot {}; witness: header slot {}, signed at slot {} by {} of {}, epoch {}, version {:02x?}, branch of {}",
        store.finalized_header.beacon().slot,
        header.beacon().slot,
        w.update.signature_slot(),
        get_bits::<S>(bits),
        bits.len(),
        w.epoch,
        w.version,
        w.branch.len()
    );

    // what the chain's own state says is what this build pins
    let pinned = chain::GLOAS.expect("the Sepolia build pins Gloas");
    assert_eq!(pinned, Gloas { epoch: 353_024, version: [0x90, 0, 0, 0x76] });
    assert_eq!(learn_gloas(&store, &[], now, &w), Ok(pinned));
    assert_eq!((w.epoch, w.version), (pinned.epoch, pinned.version));

    // it survives the bytes the program reads (CBOR)
    let again: ForkWitness = serde_cbor::from_slice(&serde_cbor::to_vec(&w).expect("CBOR")).expect("the witness reads back");
    assert_eq!(learn_gloas(&store, &[], now, &again), Ok(pinned));

    // later forks, when named, must follow the Gloas the witness names
    let after = [LaterFork { epoch: pinned.epoch + 1, version: [0x90, 0, 0, 0x77] }];
    assert_eq!(learn_gloas(&store, &after, now, &w), Ok(pinned));
    let at = [LaterFork { epoch: pinned.epoch, version: [0x90, 0, 0, 0x77] }];
    assert!(learn_gloas(&store, &at, now, &w).is_err());
}

#[test]
#[ignore = "needs the fixture fetch-witness-fixture.mjs saves (GATE_WITNESS_FIXTURE)"]
fn the_fork_is_at_node_10_of_depth_5_of_a_real_gloas_state_and_nowhere_else() {
    let v = common::fixture(VAR, NAME);
    let w = common::witness(&v["witness"]);
    let state_root = w.update.attested_header().beacon().state_root;
    assert_eq!((FORK_INDEX, FORK_DEPTH), (10, 5));
    assert_eq!(w.branch.len(), FORK_DEPTH);
    assert!(fork_in_gloas_state(state_root, chain::BEFORE_GLOAS, w.version, w.epoch, &w.branch));
    let leaf = fork_root(chain::BEFORE_GLOAS, w.version, w.epoch);
    for index in 0..32u64 {
        assert_eq!(branch_reaches(leaf, &w.branch, index, state_root), index == FORK_INDEX, "index {index}");
    }
    // another previous version is not what the state holds
    assert!(!fork_in_gloas_state(state_root, w.version, w.version, w.epoch, &w.branch));
    assert!(!fork_in_gloas_state(state_root, [0x90, 0, 0, 0x74], w.version, w.epoch, &w.branch));
}

#[test]
#[ignore = "needs the fixture fetch-witness-fixture.mjs saves (GATE_WITNESS_FIXTURE)"]
fn a_witness_changed_in_any_part_is_refused() {
    let v = common::fixture(VAR, NAME);
    let (store, now) = (store(&v), common::now(&v));
    let good = common::witness(&v["witness"]);
    let pinned = chain::GLOAS.unwrap();
    assert_eq!(learn_gloas(&store, &[], now, &good), Ok(pinned));
    let refused = |what: &str, w: &ForkWitness, now: u64| {
        let e = learn_gloas(&store, &[], now, w).err().unwrap_or_else(|| panic!("{what}: accepted"));
        println!("{what}: {e}");
        e
    };

    // one branch hash changed, each in turn
    for i in 0..5 {
        let mut w = good.clone();
        w.branch[i].0[31] ^= 1;
        refused(&format!("branch hash {i} changed"), &w, now);
    }
    // a branch of 4 or 6 hashes
    let mut w = good.clone();
    w.branch.pop();
    refused("a branch of 4", &w, now);
    let mut w = good.clone();
    w.branch.push(B256::ZERO);
    refused("a branch of 6", &w, now);
    let mut w = good.clone();
    w.branch.insert(0, B256::ZERO);
    refused("a branch of 6, the zero first", &w, now);

    // the epoch one more, one less
    let mut w = good.clone();
    w.epoch += 1;
    refused("epoch + 1", &w, now);
    let mut w = good.clone();
    w.epoch -= 1;
    refused("epoch - 1", &w, now);
    // an epoch after the witness's own header
    let mut w = good.clone();
    w.epoch = good.update.attested_header().beacon().slot / 32 + 1;
    let e = refused("an epoch after the header", &w, now);
    assert!(e.contains("before the epoch it names"), "{e}");

    // another version; and the version before Gloas
    let mut w = good.clone();
    w.version = [0x90, 0, 0, 0x77];
    refused("another version", &w, now);
    let mut w = good.clone();
    w.version = chain::BEFORE_GLOAS;
    let e = refused("the version before Gloas", &w, now);
    assert!(e.contains("the version before Gloas"), "{e}");

    // fewer than two thirds: 341 bits left (and 342 fail only at the signature, which the cleared bits no longer fit)
    assert!(common::signed(&v["witness"]["update"]) >= 342);
    let w = changed(&v, |w| common::clear_bits(&mut w["update"], 341));
    let e = refused("341 of 512 signed", &w, now);
    assert!(e.contains("two thirds"), "{e}");
    let w = changed(&v, |w| common::clear_bits(&mut w["update"], 342));
    let e = refused("342 bits left of a signature by more", &w, now);
    assert!(!e.contains("two thirds"), "{e}");

    // the signature slot moved a sync period on: the store, at a bootstrap, holds no committee of that period
    let slot = *good.update.signature_slot();
    let w = changed(&v, |w| w["update"]["signature_slot"] = Value::String((slot + 8192).to_string()));
    let e = refused("signed a sync period later", &w, now + 8192);
    assert_eq!(e, "fork witness: invalid sync committee period");
    // the signature slot moved a sync period back: it is then before the header it signs, and that is what is refused
    // (the committee of the period before is not reached; a header of that period would be from before the bootstrap)
    let w = changed(&v, |w| w["update"]["signature_slot"] = Value::String((slot - 8192).to_string()));
    let e = refused("a signature slot before the header's", &w, now);
    assert_eq!(e, "fork witness: invalid timestamp");
    // a signature slot after the clock
    let e = refused("signed after the clock", &good, slot - 1);
    assert_eq!(e, "fork witness: invalid timestamp");

    // another header under the same signature
    let w = changed(&v, |w| {
        let s = w["update"]["attested_header"]["beacon"]["proposer_index"].as_str().unwrap().parse::<u64>().unwrap();
        w["update"]["attested_header"]["beacon"]["proposer_index"] = Value::String((s + 1).to_string());
    });
    refused("another header", &w, now);
}
