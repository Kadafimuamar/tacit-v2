//! The mainnet build, which pins no Gloas epoch, walks mainnet as it is today: real data from a public beacon node,
//! through the program's own walk (`program/src/shared.rs`), natively.
//!
//!   node fetch-live.mjs mainnet /some/where/mainnet-live.json
//!   GATE_MAINNET_FIXTURE=/some/where/mainnet-live.json \
//!     cargo test --no-default-features --features mainnet --test mainnet_live -- --ignored --nocapture
//!
//! The fixture is what the redeemer's host fetches (the anchor's bootstrap, every update from the anchor's period on,
//! the finality update) as the node served it. The tests are `#[ignore]`d because the fixture is not in the tree.
#![cfg(feature = "mainnet")]

mod common;

use helios_consensus_core::types::{FinalityUpdate, LightClientHeader, Update};
use taxis_gate_core::{header_format_fits, LaterFork};
use taxis_gate_walk::shared::{chain, schedule, walk, GateInputs, Walker, S};

const VAR: &str = "GATE_MAINNET_FIXTURE";
const NAME: &str = "mainnet-live.json";

#[test]
#[ignore = "needs the fixture fetch-live.mjs saves (GATE_MAINNET_FIXTURE)"]
fn the_build_that_pins_no_gloas_walks_mainnet_today() {
    let v = common::fixture(VAR, NAME);
    let now = common::now(&v);

    // this build pins no Gloas: its schedule ends at Fulu until a walk learns more
    assert!(chain::GLOAS.is_none());
    let pinned = schedule(chain::GLOAS, &[], now);
    assert_eq!(pinned.gloas.epoch, u64::MAX);
    assert_eq!(pinned.fulu.fork_version.0, chain::BEFORE_GLOAS);

    // step by step, as the host does
    let (walker, updates) = common::step_by_step(&v);
    assert!(!updates.is_empty(), "no update was taken");
    let head = walker.store.finalized_header.clone();
    let slot = head.beacon().slot;
    assert!(slot > chain::ANCHOR_SLOT, "the head did not move past the anchor");
    assert_eq!(walker.gloas, None, "a walk with no witness knows no Gloas");
    assert!(!matches!(head, LightClientHeader::Gloas(_)), "the head is read in the earlier format");
    assert!(header_format_fits(slot, u64::MAX, false));
    let execution = head.execution().expect("the head carries its execution payload header");
    println!(
        "anchor slot {} -> finalized slot {slot} with {} updates and the finality update; {} format; execution block {} state root {}; now {now}",
        chain::ANCHOR_SLOT,
        updates.len(),
        common::format(&head),
        execution.block_number(),
        execution.state_root()
    );

    // the whole walk as the program makes it (`shared::walk`), over the same input
    let input = common::input(&v, updates);
    let reached = walk(&input).expect("the program's walk");
    assert_eq!(reached.head, head);
    assert_eq!(reached.gloas, None);
    assert_eq!(reached.gloas_epoch(), u64::MAX);

    // and over the bytes the program reads (CBOR), read back
    let bytes = serde_cbor::to_vec(&input).expect("CBOR");
    let again: GateInputs = serde_cbor::from_slice(&bytes).expect("the input reads back");
    let reached = walk(&again).expect("the program's walk over the input read back");
    assert_eq!(reached.head, head);
    assert_eq!(reached.gloas, None);
    println!("the program's input for this walk is {} bytes of CBOR", bytes.len());
}

#[test]
#[ignore = "needs the fixture fetch-live.mjs saves (GATE_MAINNET_FIXTURE)"]
fn a_walk_that_knows_no_gloas_takes_no_later_fork_and_no_minority() {
    let v = common::fixture(VAR, NAME);
    let now = common::now(&v);
    let (_, updates) = common::step_by_step(&v);

    // a later fork follows Gloas: a walk with no witness can name none
    let mut input = common::input(&v, updates);
    input.later_forks = vec![LaterFork { epoch: 600_000, version: [8, 0, 0, 0] }];
    let e = walk(&input).err().expect("a later fork with no witness is refused");
    assert!(e.contains("later forks"), "{e}");

    // an update signed by 341 of 512 is refused, by the two-thirds rule and before anything else is read
    let mut first = v["updates"]
        .as_array()
        .expect("updates")
        .iter()
        .min_by_key(|u| u["signature_slot"].as_str().unwrap().parse::<u64>().unwrap())
        .expect("an update")
        .clone();
    assert!(common::signed(&first) >= 342);
    let whole: Update<S> = serde_json::from_value(first.clone()).expect("update");
    common::clear_bits(&mut first, 341);
    let short: Update<S> = serde_json::from_value(first).expect("update");
    let b = common::bootstrap(&v);
    let mut walker = Walker::start(&b, &[], now).expect("the pinned anchor");
    let e = walker.update(&short).err().expect("341 of 512 is refused");
    assert!(e.contains("two thirds"), "{e}");
    walker.update(&whole).expect("the update as the node served it");

    // and so is a finality update signed by 341
    let mut fin = v["finality_update"].clone();
    common::clear_bits(&mut fin, 341);
    let short: FinalityUpdate<S> = serde_json::from_value(fin).expect("finality update");
    let e = walker.finality(&short).err().expect("341 of 512 is refused");
    assert!(e.contains("two thirds"), "{e}");
}
