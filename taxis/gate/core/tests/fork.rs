//! The header-format guard of the gate program (a Gloas header only from the Gloas epoch on), the forks a redeemer
//! names after Gloas, and the pieces of a fork witness: the root of the state's `fork`, its place in a Gloas state, and
//! the two-thirds rule.
use alloy_primitives::B256;
use taxis_gate_core::{
    branch_reaches, fork_in_gloas_state, fork_root, header_format_fits, later_fork_version, later_forks_fit, two_thirds,
    LaterFork, FORK_DEPTH, FORK_INDEX, SLOTS_PER_EPOCH,
};

const GLOAS: u64 = 353_024;

#[test]
fn a_header_is_read_only_in_the_format_its_epoch_has() {
    let first = GLOAS * SLOTS_PER_EPOCH;
    // before Gloas: only the earlier format
    assert!(header_format_fits(first - 1, GLOAS, false));
    assert!(!header_format_fits(first - 1, GLOAS, true));
    // from the Gloas epoch's first slot on: only Gloas
    assert!(header_format_fits(first, GLOAS, true));
    assert!(!header_format_fits(first, GLOAS, false));
    assert!(header_format_fits(first + 10 * SLOTS_PER_EPOCH, GLOAS, true));
    assert!(!header_format_fits(u64::MAX, GLOAS, false));
}

#[test]
fn a_walk_that_knows_no_gloas_reads_no_header_as_gloas() {
    // a walk that has not learned Gloas passes u64::MAX: every slot is before it
    for slot in [0, GLOAS * SLOTS_PER_EPOCH, u64::MAX] {
        assert!(header_format_fits(slot, u64::MAX, false));
        assert!(!header_format_fits(slot, u64::MAX, true));
    }
}

fn h(x: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&x[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// values from an independent implementation (Python's hashlib over the SSZ chunks, written out by hand)
const SEPOLIA_FORK: &str = "0a9da1102f15d45494bbe42d5e835bbccfa10d656991b40698e201f819e00432";
const MAINNET_FORK_505600: &str = "6066501fb56bd4b81dda6f79bc9cfd4789afcdd0ee1c332395cd324662559952";
/// a tree with `MAINNET_FORK_505600` at node 10 of depth 5 and `sha256([i])` as the sibling at height i
const ROOT: &str = "7f1b782de2fefdfcbcfbbe2d96d02850f9f85ee34a4e1e0832d7de3865736e7d";
const SIBLINGS: [&str; 5] = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
    "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986",
    "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
];
const FULU: [u8; 4] = [6, 0, 0, 0];
const SEVEN: [u8; 4] = [7, 0, 0, 0];

#[test]
fn the_root_of_a_fork_is_the_ssz_root_of_its_three_fields() {
    assert_eq!(fork_root([0x90, 0, 0, 0x75], [0x90, 0, 0, 0x76], 353_024), h(SEPOLIA_FORK));
    assert_eq!(fork_root(FULU, SEVEN, 505_600), h(MAINNET_FORK_505600));
    // each field is in the root: another epoch, version or previous version is another root
    assert_ne!(fork_root(FULU, SEVEN, 505_601), h(MAINNET_FORK_505600));
    assert_ne!(fork_root(FULU, [8, 0, 0, 0], 505_600), h(MAINNET_FORK_505600));
    assert_ne!(fork_root([5, 0, 0, 0], SEVEN, 505_600), h(MAINNET_FORK_505600));
    // and the two versions do not swap
    assert_ne!(fork_root(SEVEN, FULU, 505_600), h(MAINNET_FORK_505600));
}

#[test]
fn a_fork_is_read_only_at_its_place_in_a_gloas_state() {
    assert_eq!((FORK_INDEX, FORK_DEPTH), (10, 5));
    let root = B256::from(h(ROOT));
    let branch: Vec<B256> = SIBLINGS.iter().map(|s| B256::from(h(s))).collect();
    assert!(fork_in_gloas_state(root, FULU, SEVEN, 505_600, &branch));
    // another epoch, version or previous version is not in this state
    assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_599, &branch));
    assert!(!fork_in_gloas_state(root, FULU, [8, 0, 0, 0], 505_600, &branch));
    assert!(!fork_in_gloas_state(root, [5, 0, 0, 0], SEVEN, 505_600, &branch));
    // a branch of another length is refused, whatever it hashes to: shorter, longer, empty
    assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_600, &branch[..4]));
    let mut longer = branch.clone();
    longer.push(B256::ZERO);
    assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_600, &longer));
    assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_600, &[]));
    // one sibling changed, two siblings swapped, another state root
    for i in 0..5 {
        let mut bad = branch.clone();
        bad[i].0[0] ^= 1;
        assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_600, &bad), "sibling {i}");
    }
    let mut swapped = branch.clone();
    swapped.swap(0, 1);
    assert!(!fork_in_gloas_state(root, FULU, SEVEN, 505_600, &swapped));
    assert!(!fork_in_gloas_state(B256::repeat_byte(1), FULU, SEVEN, 505_600, &branch));
    // the same leaf and siblings at another place give another root: the place is part of what is checked
    let leaf = fork_root(FULU, SEVEN, 505_600);
    assert!(branch_reaches(leaf, &branch, 10, root));
    for index in (0..32u64).filter(|i| *i != 10) {
        assert!(!branch_reaches(leaf, &branch, index, root), "index {index}");
    }
    // an index that does not fit the depth is refused (it would otherwise be read as 10 with the high bit dropped)
    assert!(!branch_reaches(leaf, &branch, 10 + 32, root));
    assert!(!branch_reaches(leaf, &branch, u64::MAX, root));
}

#[test]
fn two_thirds_of_a_committee_is_at_least_342_of_512() {
    assert!(!two_thirds(341, 512));
    assert!(two_thirds(342, 512));
    assert!(two_thirds(512, 512));
    assert!(!two_thirds(0, 512));
    // no committee, no two thirds; and no overflow
    assert!(!two_thirds(0, 0));
    assert!(two_thirds(u64::MAX, 512));
    assert!(!two_thirds(1, u64::MAX));
}

const PINNED: [u8; 4] = [7, 0, 0, 0];
const A: LaterFork = LaterFork { epoch: GLOAS + 1000, version: [8, 0, 0, 0] };
const B: LaterFork = LaterFork { epoch: GLOAS + 5000, version: [9, 0, 0, 0] };

#[test]
fn a_list_of_later_forks_starts_after_the_pinned_one_and_rises() {
    assert!(later_forks_fit(GLOAS, &[]));
    assert!(later_forks_fit(GLOAS, &[A]));
    assert!(later_forks_fit(GLOAS, &[A, B]));
    // the pinned fork's own epoch, or one before it, is not a later fork
    assert!(!later_forks_fit(GLOAS, &[LaterFork { epoch: GLOAS, ..A }]));
    assert!(!later_forks_fit(GLOAS, &[LaterFork { epoch: GLOAS - 1, ..A }]));
    // out of order, or the same epoch twice
    assert!(!later_forks_fit(GLOAS, &[B, A]));
    assert!(!later_forks_fit(GLOAS, &[A, LaterFork { version: [9, 0, 0, 0], ..A }]));
    // any number of them
    let many = (0..200u64).map(|i| LaterFork { epoch: GLOAS + 1 + i, version: [10, 0, 0, i as u8] }).collect::<Vec<_>>();
    assert!(later_forks_fit(GLOAS, &many));
}

#[test]
fn a_signature_carries_the_version_of_the_slot_before_it() {
    let first = |f: LaterFork| f.epoch * SLOTS_PER_EPOCH;
    // no later fork: the pinned version, at any slot
    assert_eq!(later_fork_version(PINNED, &[], 0), PINNED);
    assert_eq!(later_fork_version(PINNED, &[], u64::MAX), PINNED);
    // the signature at a fork's first slot is still under the version before it (the rule reads the slot before), and
    // the one after is under the fork's
    assert_eq!(later_fork_version(PINNED, &[A, B], first(A) - 1), PINNED);
    assert_eq!(later_fork_version(PINNED, &[A, B], first(A)), PINNED);
    assert_eq!(later_fork_version(PINNED, &[A, B], first(A) + 1), A.version);
    assert_eq!(later_fork_version(PINNED, &[A, B], first(B)), A.version);
    assert_eq!(later_fork_version(PINNED, &[A, B], first(B) + 1), B.version);
    assert_eq!(later_fork_version(PINNED, &[A, B], u64::MAX), B.version);
}

/// A fork witness from the real chain (`gate/fork-witness.mjs --update-period 1379`, Sepolia): the header of the block
/// at slot 11,297,248, in the sync period Gloas began in, and the branch of `fork` in that block's state.
const WITNESS_1379: &str = include_str!("fixtures/witness-1379.json");
/// that block's root, as two public Sepolia beacon nodes (publicnode's and Lodestar's) gave it on 2026-12-27, finalized
const BLOCK_11297248: &str = "d35f977b02e1aad6bafbbeb6de0f8119b335ed09c61bb9dd968438670d3c618d";

#[test]
fn the_fork_of_a_real_gloas_state_is_at_that_place() {
    use sha2::{Digest, Sha256};
    const BEFORE: [u8; 4] = [0x90, 0, 0, 0x75];
    const AFTER: [u8; 4] = [0x90, 0, 0, 0x76];
    let w: serde_json::Value = serde_json::from_str(WITNESS_1379).unwrap();
    let text = |v: &serde_json::Value| v.as_str().unwrap().trim_start_matches("0x").to_string();
    let beacon = &w["update"]["attested_header"]["beacon"];
    let number = |name: &str| {
        let mut leaf = [0u8; 32];
        leaf[..8].copy_from_slice(&text(&beacon[name]).parse::<u64>().unwrap().to_le_bytes());
        leaf
    };
    let hash = |name: &str| h(&text(&beacon[name]));
    let pair = |a: [u8; 32], b: [u8; 32]| -> [u8; 32] { Sha256::new().chain_update(a).chain_update(b).finalize().into() };

    // the header is the chain's: its five fields hash to the block's root (the SSZ root, by plain SHA-256)
    let zero = [0u8; 32];
    let header = pair(
        pair(pair(number("slot"), number("proposer_index")), pair(hash("parent_root"), hash("state_root"))),
        pair(pair(hash("body_root"), zero), pair(zero, zero)),
    );
    assert_eq!(header, h(BLOCK_11297248));
    // a header of the Gloas era, and the witness names Sepolia's Gloas
    let slot: u64 = text(&beacon["slot"]).parse().unwrap();
    assert_eq!(slot, 11_297_248);
    assert!(slot / SLOTS_PER_EPOCH >= GLOAS);
    assert_eq!((text(&w["epoch"]).as_str(), text(&w["version"]).as_str()), ("353024", "90000076"));

    // its state holds `fork = { Fulu's version, Gloas's, 353,024 }` where the program reads it
    let state_root = B256::from(hash("state_root"));
    let branch: Vec<B256> = w["branch"].as_array().unwrap().iter().map(|s| B256::from(h(&text(s)))).collect();
    assert_eq!(branch.len(), FORK_DEPTH);
    let leaf = fork_root(BEFORE, AFTER, GLOAS);
    assert_eq!(leaf, h(SEPOLIA_FORK));
    assert!(fork_in_gloas_state(state_root, BEFORE, AFTER, GLOAS, &branch));
    // and at no other node of that depth
    for index in 0..32u64 {
        assert_eq!(branch_reaches(leaf, &branch, index, state_root), index == FORK_INDEX, "index {index}");
    }
    // no other fork is in this state: another epoch, another version, another previous version, the two swapped,
    // mainnet's
    assert!(!fork_in_gloas_state(state_root, BEFORE, AFTER, GLOAS + 1, &branch));
    assert!(!fork_in_gloas_state(state_root, BEFORE, AFTER, GLOAS - 1, &branch));
    assert!(!fork_in_gloas_state(state_root, BEFORE, [0x90, 0, 0, 0x77], GLOAS, &branch));
    assert!(!fork_in_gloas_state(state_root, [0x90, 0, 0, 0x74], AFTER, GLOAS, &branch));
    assert!(!fork_in_gloas_state(state_root, AFTER, BEFORE, GLOAS, &branch));
    assert!(!fork_in_gloas_state(state_root, FULU, SEVEN, GLOAS, &branch));
    // one hash of the branch changed, a branch one hash short, and another root of the same header
    for i in 0..FORK_DEPTH {
        let mut bad = branch.clone();
        bad[i].0[31] ^= 1;
        assert!(!fork_in_gloas_state(state_root, BEFORE, AFTER, GLOAS, &bad), "branch hash {i}");
    }
    assert!(!fork_in_gloas_state(state_root, BEFORE, AFTER, GLOAS, &branch[..FORK_DEPTH - 1]));
    assert!(!fork_in_gloas_state(B256::from(hash("body_root")), BEFORE, AFTER, GLOAS, &branch));
}
