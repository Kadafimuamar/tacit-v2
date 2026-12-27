//! What the tests of the walk share: reading a fixture of real chain data, and changing it for the refusals.
#![allow(dead_code)]
use alloy_primitives::{Address, B256, U256};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period,
    types::{Bootstrap, FinalityUpdate, LightClientHeader, LightClientStore, OptimisticUpdate, Update},
    verify_finality_update, verify_update,
};
use serde_json::Value;
use taxis_gate_core::{Burn, BurnInput, Gloas};
use taxis_gate_walk::shared::{chain, schedule, ForkWitness, GateInputs, Walker, S};

/// The fixture named by the environment variable `var`, or `tests/fixtures/<name>` when it is not set.
pub fn fixture(var: &str, name: &str) -> Value {
    let path = std::env::var(var).unwrap_or_else(|_| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR")));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e} (set {var} to the fixture)"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn version(hex: &str) -> [u8; 4] {
    let hex = hex.trim_start_matches("0x");
    assert_eq!(hex.len(), 8, "a version is four bytes");
    let mut out = [0u8; 4];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// A fork witness from the JSON `taxis/gate/fork-witness.mjs` writes, read as the host's `read_witness` reads it.
pub fn witness(v: &Value) -> ForkWitness {
    let update: OptimisticUpdate<S> = serde_json::from_value(v["update"].clone()).expect("fork witness: update");
    let epoch: u64 = match &v["epoch"] {
        Value::String(e) => e.parse().expect("fork witness: epoch"),
        e => e.as_u64().expect("fork witness: epoch"),
    };
    let branch = v["branch"]
        .as_array()
        .expect("fork witness: branch")
        .iter()
        .map(|x| x.as_str().expect("fork witness: branch").parse::<B256>().expect("fork witness: branch"))
        .collect();
    ForkWitness { before: 0, update, epoch, version: version(v["version"].as_str().expect("fork witness: version")), branch }
}

/// How many members signed: the bits set in `sync_aggregate.sync_committee_bits` of an update as a node serves it.
pub fn signed(update: &Value) -> usize {
    bits(update).iter().map(|b| b.count_ones() as usize).sum()
}

fn bits(update: &Value) -> Vec<u8> {
    let hex = update["sync_aggregate"]["sync_committee_bits"].as_str().expect("sync_committee_bits").trim_start_matches("0x");
    (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// Clear signature bits of an update until `keep` are left (the signature itself is left as it is).
pub fn clear_bits(update: &mut Value, keep: usize) {
    let mut b = bits(update);
    let mut left: usize = b.iter().map(|x| x.count_ones() as usize).sum();
    assert!(left >= keep, "only {left} bits are set");
    'all: for byte in b.iter_mut() {
        for bit in 0..8 {
            if left == keep {
                break 'all;
            }
            if *byte & (1 << bit) != 0 {
                *byte &= !(1 << bit);
                left -= 1;
            }
        }
    }
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    update["sync_aggregate"]["sync_committee_bits"] = Value::String(format!("0x{hex}"));
}

// A fixture of `fetch-live.mjs`: what the host fetches for a walk from the pinned anchor.

pub fn bootstrap(v: &Value) -> Bootstrap<S> {
    serde_json::from_value(v["bootstrap"].clone()).expect("bootstrap")
}

/// the updates in the order of their signature slots, as the host puts them
pub fn updates(v: &Value) -> Vec<Update<S>> {
    let mut u: Vec<Update<S>> = serde_json::from_value(v["updates"].clone()).expect("updates");
    u.sort_by_key(|u| *u.signature_slot());
    u
}

pub fn finality(v: &Value) -> FinalityUpdate<S> {
    serde_json::from_value(v["finality_update"].clone()).expect("finality update")
}

pub fn now(v: &Value) -> u64 {
    v["now"].as_u64().expect("now")
}

/// the burn of a walk that proves none (the host's `burn::placeholder`)
pub fn no_burn() -> Burn {
    Burn::V1(BurnInput {
        pool: Address::ZERO,
        seed: B256::ZERO,
        nonce: 0,
        balance: U256::ZERO,
        storage_root: B256::ZERO,
        code_hash: B256::ZERO,
        account_proof: vec![],
        storage_proof: vec![],
        redeem_key: B256::ZERO,
        signature: vec![0; 64],
    })
}

/// the format a header was read in: Gloas (the payload reached through a block hash) or the earlier one (the payload
/// in the header; helios reads every such header as the first of its variants that fits)
pub fn format(h: &LightClientHeader) -> &'static str {
    match h {
        LightClientHeader::Gloas(_) => "Gloas",
        _ => "earlier",
    }
}

/// Whether two light-client stores are the same in every field (compared as JSON: the store has no `==` of its own).
pub fn same_store(a: &LightClientStore<S>, b: &LightClientStore<S>) -> bool {
    serde_json::to_value(a).expect("a store as JSON") == serde_json::to_value(b).expect("a store as JSON")
}

/// helios alone on an update the walk took: verify, then apply, with nothing of the walk's own. Where helios alone
/// can follow the chain the walk's store must stay this one: the walk takes a step of its own (`Walker::cross`) only
/// for an input helios alone refuses for its sync period.
pub fn helios_alone(store: &mut LightClientStore<S>, u: &Update<S>, gloas: Option<Gloas>, now: u64) {
    verify_update(u, now, store, chain::GENESIS_ROOT, &schedule(gloas, &[], *u.signature_slot())).expect("helios verifies an update the walk took");
    apply_update(store, u);
}

/// The walk step by step, as the host's `build` makes it: the anchor, each update in the order of its signature slot
/// up to the first refused, then the finality update. Gives the walker at the head and the updates it took.
///
/// Beside it a store that helios alone moves, as the walk moved before the handoff without finality was added. After
/// every update and after the finality update the two stores are the same in every field, so the head the tests read
/// from the walker's store is helios's own. This holds for a fixture fetched in the first minutes of a sync period
/// too, with every update left in: its last update has no finalized header of its period yet, and no input needs
/// the step that update shows.
pub fn step_by_step(v: &Value) -> (Walker<'static>, Vec<Update<S>>) {
    let b = bootstrap(v);
    let mut walker = Walker::start(&b, &[], now(v)).expect("the pinned anchor");
    let mut alone = LightClientStore::<S>::default();
    apply_bootstrap(&mut alone, &b);
    let mut all = updates(v);
    let mut keep = 0;
    for u in &all {
        if let Err(e) = walker.update(u) {
            println!("stopped at the update signed at slot {}: {e}", u.signature_slot());
            break;
        }
        helios_alone(&mut alone, u, walker.gloas, now(v));
        assert!(same_store(&walker.store, &alone), "after the update signed at slot {}: the walk's store is not helios's own", u.signature_slot());
        let (attested, finalized) = (u.attested_header().beacon().slot, u.finalized_header().beacon().slot);
        println!(
            "update signed at slot {}: attested slot {attested} (period {}), its finalized slot {finalized} (period {}); the store's finalized slot {} ({} format)",
            u.signature_slot(),
            calc_sync_period::<S>(attested),
            calc_sync_period::<S>(finalized),
            walker.store.finalized_header.beacon().slot,
            format(&walker.store.finalized_header)
        );
        keep += 1;
    }
    println!("{keep} of {} updates taken", all.len());
    all.truncate(keep);
    let fin = finality(v);
    walker.finality(&fin).expect("the finality update");
    verify_finality_update(&fin, now(v), &alone, chain::GENESIS_ROOT, &schedule(walker.gloas, &[], *fin.signature_slot()))
        .expect("helios verifies the finality update the walk took");
    apply_finality_update(&mut alone, &fin);
    assert!(same_store(&walker.store, &alone), "after the finality update: the walk's store is not helios's own");
    println!(
        "finality update signed at slot {}: attested slot {}, its finalized slot {}; the store's finalized slot {}; the store is helios's own after every step",
        fin.signature_slot(),
        fin.attested_header().beacon().slot,
        fin.finalized_header().beacon().slot,
        walker.store.finalized_header.beacon().slot
    );
    (walker, all)
}

/// the program's input for the walk `step_by_step` made, with no burn
pub fn input(v: &Value, updates: Vec<Update<S>>) -> GateInputs {
    GateInputs {
        bootstrap: bootstrap(v),
        updates,
        finality_update: finality(v),
        expected_current_slot: now(v),
        later_forks: vec![],
        fork_witness: None,
        execution_header: None,
        burn: no_burn(),
    }
}
