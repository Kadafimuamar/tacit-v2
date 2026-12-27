//! A cross-out the wallet made on an anvil fork of Ethereum (tests/wallet-fork/exits-fork.mjs), taken through this crate's
//! relay: the entry `BridgeGate.crossOut` recorded there (read back from the chain: its event, its block's time and the
//! gate's running hash) is given to the assembler, the wallet's 0x6F mint transaction is put in a Bitcoin block, and the
//! witness stream is replayed through `run_relay`, the function the relay guest runs. The note it mints has to be the
//! destination the wallet bound on Ethereum.
//!
//! What stands in: the Bitcoin block (mined here at the test difficulty, around the wallet's transaction) and the block
//! times before it. The transaction, the entry and the gate's hash are the fork's.
//!
//! The file is the one that test writes (`crossout.json`); the test passes without it, having checked nothing:
//!   cd tests/wallet-fork/crossout-judge && WALLET_FORK_CROSSOUT=<file> cargo test --locked --test wallet_fork_crossout -- --nocapture
use cxfer_core::bitcoin::{self, compute_merkle_root_checked, double_sha256};
use cxfer_core::gate_mirror::{Block, GateAssembler};
use cxfer_core::gate_relay::run_relay;
use cxfer_core::gate_scan::{crossout_log_hash, gate_chain_binding, CrossOutEntry, ADMIT_MARGIN, MTP_WINDOW};
use cxfer_core::gate_stream::{StreamReader, StreamWriter};
use cxfer_core::{btc_note_leaf, claim_id, keccak_merkle_root, pedersen_commit_xy};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string").trim_start_matches("0x")).expect("hex")
}
fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}
fn num(v: &Value) -> u64 {
    v.as_str().expect("decimal string").parse().expect("u64")
}

fn varint(n: usize) -> Vec<u8> {
    assert!(n < 0xfd);
    vec![n as u8]
}

/// A SegWit coinbase committing the BIP141 witness root of `others` (as gate_mirror's own tests build one).
fn coinbase(height: u8, others: &[Vec<u8>]) -> Vec<u8> {
    let mut wtxids = vec![[0u8; 32]];
    wtxids.extend(others.iter().map(|t| double_sha256(t)));
    let root = compute_merkle_root_checked(&wtxids).expect("witness root");
    let mut pre = [0u8; 64];
    pre[..32].copy_from_slice(&root);
    let commitment = double_sha256(&pre);
    let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    spk.extend_from_slice(&commitment);
    let mut t = vec![0x01, 0, 0, 0, 0x00, 0x01, 0x01];
    t.extend_from_slice(&[0u8; 32]);
    t.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    t.extend_from_slice(&[0x02, 0x01, height]);
    t.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    t.push(0x02);
    t.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    t.extend_from_slice(&[0x01, 0x51]);
    t.extend_from_slice(&0u64.to_le_bytes());
    t.extend(varint(spk.len()));
    t.extend_from_slice(&spk);
    t.extend_from_slice(&[0x01, 0x20]);
    t.extend_from_slice(&[0u8; 32]);
    t.extend_from_slice(&[0u8; 4]);
    t
}

/// A block over `others` at header time `time`, mined at the test difficulty.
fn block(prev: [u8; 32], height: u8, time: u32, others: Vec<Vec<u8>>) -> Block {
    let mut txs = vec![coinbase(height, &others)];
    txs.extend(others);
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| bitcoin::compute_txid(t).expect("txid")).collect();
    let merkle = compute_merkle_root_checked(&txids).expect("merkle root");
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&time.to_le_bytes());
    h[72..76].copy_from_slice(&0x1f7fffffu32.to_le_bytes());
    for nonce in 0u32..5_000_000 {
        h[76..80].copy_from_slice(&nonce.to_le_bytes());
        if bitcoin::verify_header_chain(&[&h[..]]).is_some() {
            return Block { header: h.to_vec(), txs };
        }
    }
    panic!("no PoW nonce");
}

/// The relay's state after one Bitcoin block holding `mint_tx`, with `entry` as the gate's whole log: the stream is
/// replayed through the guest's `run_relay` and has to commit what the assembler predicted.
fn relay(chain: u64, gate: [u8; 20], entry: CrossOutEntry, mint_tx: &[u8]) -> GateAssembler {
    // Bitcoin's clock: the last eleven blocks and this one are stamped an admission margin and ten minutes after the entry
    let stamp = (entry.time + ADMIT_MARGIN + 600) as u32;
    let mut asm = GateAssembler::new(chain, gate, 100);
    asm.state.block_times = [stamp; MTP_WINDOW];
    asm.state.cutoff = stamp as u64 - ADMIT_MARGIN;
    asm.record_crossout(entry);
    let b = block([0xaa; 32], 101, stamp, vec![mint_tx.to_vec()]);
    let mut w = StreamWriter::new();
    let pv = asm.assemble_relay(&mut w, 101, &[b]);
    let mut r = StreamReader::new(w.items.clone());
    let got = run_relay(&mut r);
    r.finish();
    assert_eq!(got, pv, "the guest's committed values are the assembler's");
    asm
}

#[test]
fn the_wallets_cross_out_on_the_fork_is_minted_by_the_relay() {
    let Some(path) = std::env::var("WALLET_FORK_CROSSOUT").ok().filter(|p| !p.is_empty()) else {
        eprintln!("wallet_fork_crossout: WALLET_FORK_CROSSOUT names no file, nothing checked");
        return;
    };
    let j: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("the fork test's crossout.json")).expect("json");
    let chain = num(&j["chainId"]);
    let gate: [u8; 20] = bytes(&j["gate"]).try_into().expect("20 bytes");
    let (claim, dest, bridge_id) = (b32(&j["claimId"]), b32(&j["destCommitment"]), b32(&j["bridgeId"]));
    let (units, time) = (num(&j["units"]), num(&j["time"]));
    let dest_key = b32(&j["destKey"]);
    let mint_tx = bytes(&j["mintTx"]);
    assert_eq!(chain, 1, "the fork is of Ethereum");

    // the id the gate gives ETH is this crate's id for (chain, gate, the zero token)
    let mut pre = b"tacit-evm-token-v2".to_vec();
    pre.extend_from_slice(&chain.to_be_bytes());
    pre.extend_from_slice(&gate);
    pre.extend_from_slice(&[0u8; 20]);
    let id: [u8; 32] = Sha256::digest(&pre).into();
    assert_eq!(id, bridge_id, "bridgeIdFor(0) on the fork");

    // the destination on chain is the leaf of the note a mint to the wallet's key makes
    let (cx, cy) = pedersen_commit_xy(units, &[0u8; 32]);
    assert_eq!(btc_note_leaf(&bridge_id, &cx, &cy, &dest_key), dest, "the destination the gate recorded");
    // the claim id on chain, from the spend's first nullifier
    assert_eq!(claim_id(1, &dest, &b32(&j["nullifier"]), &bridge_id), claim, "the claim id the gate recorded");
    // the gate's running hash after this one entry
    let entry = CrossOutEntry { claim_id: claim, dest_commitment: dest, bridge_id, units, time };
    let cb = gate_chain_binding(chain, &gate);
    assert_eq!(crossout_log_hash(&cb, &[0u8; 32], &entry), b32(&j["hashAt1"]), "crossOutHashAt(1) on the fork");

    // the relay mints it: one note, whose leaf is the destination
    let asm = relay(chain, gate, entry, &mint_tx);
    assert_eq!(asm.state.crossouts_folded(), 1, "the cross-out was minted");
    assert_eq!(asm.state.note_count, 1);
    assert_eq!(asm.state.live.len(), 1);
    assert_eq!(asm.state.pool_root, keccak_merkle_root(&[dest]), "the minted note is the destination");

    // the same transaction against an entry whose destination differs by one bit mints nothing: a wrong destination
    // bound on Ethereum has no mint, which is why the wallet works it out itself
    let mut wrong = dest;
    wrong[31] ^= 1;
    let off = relay(chain, gate, CrossOutEntry { dest_commitment: wrong, ..entry }, &mint_tx);
    assert_eq!(off.state.crossouts_folded(), 0);
    assert_eq!(off.state.note_count, 0, "no note for a destination the mint does not open");
    // and neither does an entry for other units
    let short = relay(chain, gate, CrossOutEntry { units: units - 1, ..entry }, &mint_tx);
    assert_eq!(short.state.note_count, 0, "no note for other units");
    println!(
        "wallet_fork_crossout: claim {} of {} units minted by run_relay to the wallet's key; 2 near misses mint nothing",
        hex::encode(claim),
        units
    );
}
