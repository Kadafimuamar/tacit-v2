//! The Sepolia build, which pins Gloas (history there), walks Sepolia as it is today: real data from a public beacon
//! node, through the program's own walk (`program/src/shared.rs`), natively. Every header on the way is a Gloas
//! header, so this is the walk a build that learned Gloas from a fork witness makes from there on.
//!
//!   node fetch-live.mjs sepolia /some/where/sepolia-live.json
//!   GATE_SEPOLIA_FIXTURE=/some/where/sepolia-live.json cargo test --test sepolia_live -- --ignored --nocapture
//!
//! The test is `#[ignore]`d because the fixture is not in the tree.
#![cfg(feature = "sepolia")]

mod common;

use helios_consensus_core::types::LightClientHeader;
use taxis_gate_core::header_format_fits;
use taxis_gate_walk::shared::{chain, walk, GateInputs};

#[test]
#[ignore = "needs the fixture fetch-live.mjs saves (GATE_SEPOLIA_FIXTURE)"]
fn the_build_that_pins_gloas_walks_sepolia_today() {
    let v = common::fixture("GATE_SEPOLIA_FIXTURE", "sepolia-live.json");
    let pinned = chain::GLOAS.expect("the Sepolia build pins Gloas");

    let (walker, updates) = common::step_by_step(&v);
    assert!(!updates.is_empty(), "no update was taken");
    let head = walker.store.finalized_header.clone();
    let slot = head.beacon().slot;
    assert!(slot > chain::ANCHOR_SLOT, "the head did not move past the anchor");
    assert_eq!(walker.gloas, Some(pinned));
    let LightClientHeader::Gloas(h) = &head else { panic!("the head is not a Gloas header") };
    assert!(header_format_fits(slot, pinned.epoch, true));
    println!(
        "anchor slot {} -> finalized slot {slot} with {} updates and the finality update; {} format; execution block hash {}; now {}",
        chain::ANCHOR_SLOT,
        updates.len(),
        common::format(&head),
        h.execution_block_hash,
        common::now(&v)
    );

    // the whole walk as the program makes it, and over the bytes the program reads (CBOR)
    let input = common::input(&v, updates);
    let reached = walk(&input).expect("the program's walk");
    assert_eq!(reached.head, head);
    assert_eq!(reached.gloas, Some(pinned));
    assert_eq!(reached.gloas_epoch(), pinned.epoch);
    let bytes = serde_cbor::to_vec(&input).expect("CBOR");
    let again: GateInputs = serde_cbor::from_slice(&bytes).expect("the input reads back");
    assert_eq!(walk(&again).expect("the program's walk over the input read back").head, head);
    println!("the program's input for this walk is {} bytes of CBOR", bytes.len());
}
