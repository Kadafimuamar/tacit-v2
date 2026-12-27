//! The execution header is read from its bytes: only the hash of all of them and the fourth item matter.
use taxis_gate_core::{alloy_rlp, execution_state_root};

use alloy_primitives::{b256, hex, keccak256, B256};

/// a mainnet header (block 26715181), as the chain hashes it
const RAW: &str = include_str!("fixtures/header-mainnet.hex");
const HASH: B256 = b256!("0x3ac8d4da7969e04467dc6d5860685e790e5c1a2b7c70fe2cce269083b983efdc");
const STATE_ROOT: B256 = b256!("0xa6eab968372cec2a2235a83a4a1294ad853cb16a411b05bea35eb712806a2e7b");

/// one RLP list of items already encoded
fn list(items: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::Header { list: true, payload_length: items.len() }.encode(&mut out);
    out.extend_from_slice(items);
    out
}

fn word(x: u8) -> Vec<u8> {
    alloy_rlp::encode(B256::repeat_byte(x))
}

fn read(raw: &[u8]) -> Option<B256> {
    execution_state_root(raw, keccak256(raw))
}

#[test]
fn a_mainnet_header_gives_its_state_root() {
    let raw = hex::decode(RAW.trim()).unwrap();
    assert_eq!(execution_state_root(&raw, HASH), Some(STATE_ROOT));
    assert_eq!(execution_state_root(&raw, B256::ZERO), None);
}

#[test]
fn a_field_a_later_fork_appends_stops_nothing() {
    let raw = hex::decode(RAW.trim()).unwrap();
    let mut rest = &raw[..];
    alloy_rlp::Header::decode(&mut rest).unwrap();
    let mut items = rest.to_vec();
    items.extend(word(9));
    // and one that is itself a list
    items.extend(list(&word(8)));
    assert_eq!(read(&list(&items)), Some(STATE_ROOT));
}

#[test]
fn what_is_not_a_header_is_refused() {
    let three: Vec<u8> = [word(1), word(2), word(3)].concat();
    let four: Vec<u8> = [three.clone(), word(4)].concat();
    assert_eq!(read(&list(&four)), Some(B256::repeat_byte(4)));
    // too few items, a state root that is a list or not 32 bytes, not a list, bytes after the list, nothing
    assert_eq!(read(&list(&three)), None);
    assert_eq!(read(&list(&[three.clone(), list(&word(4))].concat())), None);
    assert_eq!(read(&list(&[three.clone(), alloy_rlp::encode([4u8; 31])].concat())), None);
    assert_eq!(read(&word(4)), None);
    assert_eq!(read(&[list(&four), vec![0]].concat()), None);
    assert_eq!(read(&list(&four)[..50]), None);
    assert_eq!(read(&[]), None);
}
