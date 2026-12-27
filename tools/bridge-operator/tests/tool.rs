//! The tool on synthetic chains (blocks built the way the assembler's own tests build them) and against stand-in nodes.
//! Every stream these tests accept was read back from its file and replayed through `run_relay` / `run_mint`.

mod common;
use common::*;

use bridge_operator::blocks::{self, serialize_block, BlockSource};
use bridge_operator::relay::{self, plain_step_bytes, Deployment, Limits, Resume, DEFAULT_MAX_STEP_BYTES};
use bridge_operator::rpc::Rpc;
use bridge_operator::util::hex0x;
use bridge_operator::{ethlog, mint, stream};
use cxfer_core::gate_mint::{encode_mint_pv, gate_dest_commitment, memo_hash, Minted};
use cxfer_core::gate_mirror::GateAssembler;
use cxfer_core::gate_scan::{gate_chain_binding, CrossOutEntry};
use cxfer_core::gate_stream::{Item, StreamWriter};
use cxfer_core::{bitcoin, bridge_burn_id, btc_note_leaf, keccak_bytes, keccak_merkle_root, nullifier, pedersen_commit_xy, BURN_SOURCE_REFLECTED};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn dep() -> Deployment {
    Deployment { chain_id: CHAIN, gate: GATE, genesis_height: GENESIS, genesis_anchor: Some(ANCHOR), genesis_digest: None }
}
fn src(chain: &Chain) -> BlockSource {
    BlockSource { dir: Some(chain.dir.clone()), rpc: None }
}
fn limits(bytes: u64) -> Limits {
    Limits { max_step_bytes: bytes, max_step_inputs: None, max_step_blocks: None }
}
fn from_genesis() -> Resume {
    Resume { height: GENESIS, attested_crossouts: None, expect_digest: None }
}

/// `relay` from `resume` through `to`: the output directory and what the run returned.
fn relay_run(d: &Deployment, chain: &Chain, log: Option<&ethlog::LogFile>, resume: &Resume, to: u64, lim: &Limits) -> (PathBuf, Result<Value, String>) {
    let out = scratch("out");
    let r = relay::rebuild(d, &src(chain), log, resume).and_then(|mut m| relay::emit(d, &src(chain), &mut m, to, lim, &out));
    (out, r)
}

/// Checks a run's files against its manifest: every stream, read from disk, replays through `run_relay` to its
/// `pv.hex`; takes the input-region bytes the manifest says, within the run's limit; and the steps are ones
/// `BridgeGate.attestReflection` takes in this order (each starts from the digest the one before it committed, which is
/// the known digest or one recorded against it). Returns each step's kind and the last digest.
fn check_run(out: &Path) -> (Vec<String>, String) {
    let m = read_json(&out.join("manifest.json"));
    let max = m["limits"]["max_step_bytes"].as_u64().unwrap();
    let mut known = m["resume_digest"].as_str().unwrap().to_string();
    let mut partial: HashMap<String, String> = HashMap::new();
    let mut last = known.clone();
    let mut kinds = Vec::new();
    for (i, s) in m["steps"].as_array().unwrap().iter().enumerate() {
        assert_eq!(s["step"], i + 1);
        let file = out.join(s["stream"].as_str().unwrap());
        let got = relay::replay_relay_file(&file).expect("the written stream replays");
        assert_eq!(hex::encode(&got), std::fs::read_to_string(out.join(s["pv"].as_str().unwrap())).unwrap().trim());
        let items = stream::decode(&std::fs::read(&file).unwrap()).unwrap();
        let size = stream::ziren_input_bytes(&items);
        assert_eq!(size, s["ziren_input_bytes"].as_u64().unwrap());
        assert!(size <= max, "step {} takes {size} bytes, over {max}", i + 1);
        let pv = relay::parse_pv(&got).unwrap();
        let (prior, new) = (hex0x(&pv.prior_digest), hex0x(&pv.new_digest));
        assert_eq!(prior, last, "step {} starts from the digest the step before it committed", i + 1);
        assert!(prior == known || partial.get(&prior) == Some(&known), "step {}: the gate holds its prior digest", i + 1);
        let kind = s["kind"].as_str().unwrap().to_string();
        if pv.pool_root == [0u8; 32] {
            partial.insert(new.clone(), known.clone());
            assert_ne!(kind, "blocks");
            assert_eq!(s["gate"]["ends_on_block_boundary"], false);
        } else {
            known = new.clone();
            assert_eq!(kind, "blocks");
        }
        last = new;
        kinds.push(kind);
    }
    assert_eq!(m["end"]["digest"].as_str().unwrap(), last);
    for f in std::fs::read_dir(out).unwrap() {
        let name = f.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".tmp"), "no temporary file is left: {name}");
    }
    (kinds, last)
}

fn step_files(out: &Path) -> usize {
    std::fs::read_dir(out).unwrap().filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().ends_with(".relay.stream")).count()
}

/// A log file in the tool's format, for a log read outside the tool.
fn write_log(chain: u64, gate: &[u8; 20], entries: &[CrossOutEntry], through: u64) -> ethlog::LogFile {
    ethlog::load(&write_log_file(chain, gate, entries, through), chain, gate).expect("the log file loads")
}

fn write_log_file(chain: u64, gate: &[u8; 20], entries: &[CrossOutEntry], through: u64) -> PathBuf {
    let v = json!({
        "gate_chain_id": chain,
        "gate_address": hex0x(gate),
        "complete_through_time": through,
        "cross_out_count": entries.len(),
        "cross_out_hash": hex0x(&ethlog::running_hash(&gate_chain_binding(chain, gate), entries)),
        "entries": entries.iter().map(|e| json!({
            "claim_id": hex0x(&e.claim_id), "dest_commitment": hex0x(&e.dest_commitment), "bridge_id": hex0x(&e.bridge_id),
            "units": e.units.to_string(), "time": e.time,
        })).collect::<Vec<_>>(),
    });
    let p = scratch("log").join("log.json");
    std::fs::write(&p, v.to_string()).unwrap();
    p
}

fn entry(claim: [u8; 32], units: u64, auth: &[u8; 32], time: u64) -> CrossOutEntry {
    let (cx, cy) = pedersen_commit_xy(units, &[0u8; 32]);
    CrossOutEntry { claim_id: claim, dest_commitment: btc_note_leaf(&ASSET, &cx, &cy, auth), bridge_id: ASSET, units, time }
}

/// The 0x6F transaction that mints `entry`'s note to `auth`, funded by an outpoint named after `funding`.
fn mint_tx(e: &CrossOutEntry, auth: &[u8; 32], funding: u8) -> Vec<u8> {
    let (cx, cy) = pedersen_commit_xy(e.units, &[0u8; 32]);
    tx(&[([funding; 32], 0)], &[(546, p2tr(auth))], Some(&mint_env(&ASSET, &e.claim_id, &cx, &cy, e.units)))
}

// ── the stream file ──

#[test]
fn a_stream_file_is_the_hosts_format_and_counts_like_the_ziren_host() {
    // the four items of contracts/ziren/pool-s/host/src/main.rs's own test, and its expected bytes and count
    let items = vec![Item::Bytes(vec![1, 2, 3, 4, 5]), Item::U64(7), Item::U32(7), Item::U8(7)];
    let mut want = vec![0u8, 5, 0, 0, 0, 1, 2, 3, 4, 5];
    want.push(1);
    want.extend_from_slice(&7u64.to_le_bytes());
    want.push(2);
    want.extend_from_slice(&7u32.to_le_bytes());
    want.extend_from_slice(&[3, 7]);
    let bytes = stream::encode(&items).unwrap();
    assert_eq!(bytes, want);
    assert_eq!(stream::decode(&bytes).unwrap(), items);
    assert_eq!(items.iter().map(stream::ziren_item_bytes).collect::<Vec<_>>(), [16, 8, 4, 4]);
    assert_eq!(stream::ziren_input_bytes(&items), 32);
    assert_eq!(stream::ZIREN_INPUT_REGION_BYTES, 268_369_920);
    assert!(DEFAULT_MAX_STEP_BYTES < stream::ZIREN_INPUT_REGION_BYTES);
}

#[test]
fn a_stream_file_with_a_bad_tag_or_cut_short_is_refused() {
    assert!(stream::decode(&[4, 0]).unwrap_err().contains("bad stream tag 4 at byte 0"));
    assert!(stream::decode(&[1, 0, 0]).unwrap_err().contains("cut short"));
    assert!(stream::decode(&[0, 9, 0, 0, 0, 1]).unwrap_err().contains("cut short"));
    assert_eq!(stream::decode(&[]).unwrap(), vec![]);
}

// ── blocks ──

#[test]
fn a_raw_block_is_cut_back_into_its_transactions() {
    let auth = xonly(&AUTH_SEED);
    let e = entry([0x77; 32], UNITS, &auth, EARLIER);
    let others = vec![mint_tx(&e, &auth, 1), tx(&[([2; 32], 0), ([3; 32], 7)], &[(546, p2tr(&auth)), (0, vec![0x6a])], None)];
    let (b, hash) = block_at(ANCHOR, 101, T0, others);
    let back = blocks::parse_block(&serialize_block(&b)).unwrap();
    assert_eq!((&back.header, &back.txs), (&b.header, &b.txs));
    let c = blocks::check_block(101, &back, Some(&ANCHOR)).unwrap();
    assert_eq!((c.hash, c.prev, c.inputs.as_slice()), (hash, ANCHOR, &[1u32, 1, 2][..]));
    let mut long = serialize_block(&b);
    long.push(0);
    assert!(blocks::parse_block(&long).unwrap_err().contains("follow the last"));
    long.truncate(long.len() - 9);
    assert!(blocks::parse_block(&long).is_err());
}

// ── relay: whole blocks ──

#[test]
fn blocks_with_nothing_for_the_pool_pack_into_steps_that_replay() {
    let mut chain = Chain::new("plain");
    for i in 0..14u8 {
        let others = if i % 3 == 0 { vec![tx(&[([0x30 + i; 32], 0), ([0x31 + i; 32], 1)], &[(546, p2tr(&[0x55; 32]))], None)] } else { vec![] };
        chain.push(T0, others);
    }
    // one step holds them all, and takes exactly the bytes the planner's estimate says
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 114, &limits(DEFAULT_MAX_STEP_BYTES));
    let m = r.unwrap();
    let (kinds, whole) = check_run(&out);
    assert_eq!(kinds, ["blocks"]);
    let plain: u64 = chain.blocks.iter().enumerate().map(|(i, b)| blocks::check_block(101 + i as u64, b, None).unwrap().plain_bytes).sum();
    assert_eq!(m["steps"][0]["ziren_input_bytes"], plain_step_bytes(false, 0, plain));
    assert_eq!((m["steps"][0]["blocks_read"].as_u64(), m["complete"].as_bool()), (Some(14), Some(true)));
    assert_eq!(m["steps"][0]["public_values"]["bitcoinHeight"], 114);
    assert_eq!(m["steps"][0]["public_values"]["bitcoinPrevHash"], hex0x(&ANCHOR));
    assert_eq!(m["steps"][0]["public_values"]["bitcoinTipHash"], hex0x(&chain.tip));

    // five blocks a step: three steps, the same end
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 114, &Limits { max_step_blocks: Some(5), ..limits(DEFAULT_MAX_STEP_BYTES) });
    let m5 = r.unwrap();
    let (kinds, end) = check_run(&out);
    assert_eq!((kinds.len(), end.as_str()), (3, whole.as_str()));
    assert_eq!(m5["steps"].as_array().unwrap().iter().map(|s| s["blocks_read"].as_u64().unwrap()).collect::<Vec<_>>(), [5, 5, 4]);

    // a byte limit that holds two of the larger blocks: more steps, the same end
    let two = plain_step_bytes(false, 0, 2 * blocks::check_block(101, &chain.blocks[0], None).unwrap().plain_bytes);
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 114, &limits(two));
    r.unwrap();
    let (kinds, end) = check_run(&out);
    assert!(kinds.len() >= 5 && kinds.iter().all(|k| k == "blocks"), "{kinds:?}");
    assert_eq!(end, whole);

    // a later run starts where the gate stands: rebuilt to 105 and held to the digest the first run ended on
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 105, &limits(DEFAULT_MAX_STEP_BYTES));
    let first = r.unwrap();
    check_run(&out);
    let at_105 = bridge_operator::util::unhex_n::<32>(first["end"]["digest"].as_str().unwrap(), "digest").unwrap();
    let resume = Resume { height: 105, attested_crossouts: None, expect_digest: Some(at_105) };
    let (out, r) = relay_run(&dep(), &chain, None, &resume, 114, &limits(DEFAULT_MAX_STEP_BYTES));
    let second = r.unwrap();
    assert_eq!(second["resume_digest"], first["end"]["digest"]);
    assert_eq!(second["resume_block_hash"], first["end"]["last_whole_block_hash"]);
    assert_eq!(check_run(&out).1, whole);

    // a digest that is not the rebuilt state's stops the run before anything is written
    let wrong = Resume { height: 104, attested_crossouts: None, expect_digest: Some(at_105) };
    let (out, r) = relay_run(&dep(), &chain, None, &wrong, 114, &limits(DEFAULT_MAX_STEP_BYTES));
    assert!(r.unwrap_err().contains("not the expected"));
    assert!(!out.join("manifest.json").exists() && step_files(&out) == 0);

    // an output directory that holds a run is not written over
    let m = relay::rebuild(&dep(), &src(&chain), None, &from_genesis());
    let again = relay::emit(&dep(), &src(&chain), &mut m.unwrap(), 114, &limits(DEFAULT_MAX_STEP_BYTES), &out);
    assert!(again.is_ok(), "the refused run left the directory empty");
    let m = relay::rebuild(&dep(), &src(&chain), None, &from_genesis());
    assert!(relay::emit(&dep(), &src(&chain), &mut m.unwrap(), 114, &limits(DEFAULT_MAX_STEP_BYTES), &out).unwrap_err().contains("already holds a run"));
}

// ── relay: a cross-out minted, burned, and the mint stream for the burn ──

const INNER: [u8; 32] = [0x2a; 32];
const UNITS_OUT: u64 = 900;
const FEE_TO: [u8; 20] = [0xfe; 20];

/// One cross-out, minted in block 107 and burned in block 108 toward the gate: the chain, the gate's log file, the burn
/// request (as the burns file holds it) and the txid of the minting transaction.
fn round_trip() -> (Chain, PathBuf, Value, [u8; 32]) {
    let auth = xonly(&AUTH_SEED);
    let cb = gate_chain_binding(CHAIN, &GATE);
    let e = entry([0x77; 32], UNITS, &auth, EARLIER);
    let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
    let log = write_log_file(CHAIN, &GATE, &[e], T0 as u64 + 10_000);
    let mut chain = Chain::new("round-trip");
    for _ in 0..6 {
        chain.push(T0, vec![]);
    }
    let minting = mint_tx(&e, &auth, 1);
    let mint_txid = bitcoin::compute_txid(&minting).unwrap();
    chain.push(T0, vec![minting]);
    let src_leaf = btc_note_leaf(&ASSET, &cx, &cy, &auth);
    let memo = vec![0x5au8; 1152];
    let dest = gate_dest_commitment(&INNER, UNITS_OUT, &memo_hash(&memo), &FEE_TO);
    let burn = tx(
        &[([0xc0; 32], 0), (mint_txid, 0)],
        &[(546, p2tr(&[0x55; 32]))],
        Some(&burn_env(&ASSET, &nullifier(&src_leaf), &dest, &cb, &mint_txid, 0, &AUTH_SEED)),
    );
    chain.push(T0, vec![burn]);
    let request = json!({
        "spent_txid": hex::encode(mint_txid), "spent_vout": 0, "asset": hex0x(&ASSET), "cx": hex0x(&cx), "cy": hex0x(&cy),
        "auth_key": hex0x(&auth), "bound": 0, "total_units": UNITS.to_string(), "blinding": hex0x(&[0u8; 32]), "units_out": UNITS_OUT,
        "inner": hex0x(&INNER), "memo": hex0x(&memo), "fee_to": hex0x(&FEE_TO),
    });
    (chain, log, request, mint_txid)
}

#[test]
fn a_cross_out_is_minted_then_burned_and_the_mint_stream_replays() {
    let (chain, log_file, request, mint_txid) = round_trip();
    let log = ethlog::load(&log_file, CHAIN, &GATE).unwrap();
    let cb = gate_chain_binding(CHAIN, &GATE);
    let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
    let src_leaf = btc_note_leaf(&ASSET, &cx, &cy, &xonly(&AUTH_SEED));
    let (inner, units_out, memo, fee_to) = (INNER, UNITS_OUT, vec![0x5au8; 1152], FEE_TO);

    let (out, r) = relay_run(&dep(), &chain, Some(&log), &from_genesis(), 108, &Limits { max_step_blocks: Some(3), ..limits(DEFAULT_MAX_STEP_BYTES) });
    let m = r.unwrap();
    let (kinds, _) = check_run(&out);
    assert_eq!(kinds, ["blocks", "blocks", "blocks"]);
    let steps = m["steps"].as_array().unwrap();
    // the entry is taken in by the step whose cutoff reaches it (block 106), the note is minted in 107 and burned in 108
    assert_eq!(steps.iter().map(|s| s["public_values"]["crossOutCount"].as_u64().unwrap()).collect::<Vec<_>>(), [0, 1, 1]);
    assert_eq!(steps[1]["public_values"]["crossOutCutoff"], T0 as u64);
    assert_eq!(steps[2]["public_values"]["bitcoinPoolRoot"], hex0x(&keccak_merkle_root(&[src_leaf])));
    let (pool_root, burn_root) = (
        bridge_operator::util::unhex_n::<32>(steps[2]["public_values"]["bitcoinPoolRoot"].as_str().unwrap(), "root").unwrap(),
        bridge_operator::util::unhex_n::<32>(steps[2]["public_values"]["bitcoinBurnRoot"].as_str().unwrap(), "root").unwrap(),
    );

    // without the log the same blocks mint nothing (and the gate would refuse the steps: its log is not empty)
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 108, &limits(DEFAULT_MAX_STEP_BYTES));
    assert_eq!(r.unwrap()["steps"][0]["public_values"]["bitcoinPoolRoot"], hex0x(&keccak_merkle_root(&[])));
    check_run(&out);

    // the mint stream for that burn, from a burn requests file, against the roots the relay's last step committed
    let burns_file = scratch("burns").join("burns.json");
    std::fs::write(&burns_file, json!([request]).to_string()).unwrap();
    let burns = mint::parse_burns(&burns_file).unwrap();
    let at_108 = Resume { height: 108, attested_crossouts: None, expect_digest: None };
    let mirror = relay::rebuild(&dep(), &src(&chain), Some(&log), &at_108).unwrap();
    let out = scratch("mint");
    let mm = mint::emit(&mirror, 108, &burns, &out).unwrap();
    let got = mint::replay_mint_file(&out.join("mint.stream")).expect("the written mint stream replays");
    assert_eq!(hex::encode(&got), std::fs::read_to_string(out.join("mint.pv.hex")).unwrap().trim());
    let burn_id = bridge_burn_id(BURN_SOURCE_REFLECTED, &mint_txid, 0, &src_leaf, &cb);
    let minted = Minted { bridge_id: ASSET, burn_id, units_out, fee: UNITS - units_out, inner, memo_hash: memo_hash(&memo), fee_to };
    assert_eq!(got, encode_mint_pv(&cb, &burn_root, &pool_root, &[minted]), "the mint's public values, on the relay's committed roots");
    assert_eq!(mm["mints"][0]["burnId"], hex0x(&burn_id));
    let items = stream::decode(&std::fs::read(out.join("mint.stream")).unwrap()).unwrap();
    assert_eq!(stream::ziren_input_bytes(&items), mm["ziren_input_bytes"].as_u64().unwrap());

    // a request the burner did not pin is refused, and nothing is written for it
    for (name, change) in [("units_out", json!(901)), ("spent_vout", json!(1)), ("fee_to", json!(hex0x(&[1u8; 20])))] {
        let mut bad = request.clone();
        bad[name] = change;
        std::fs::write(&burns_file, json!([bad]).to_string()).unwrap();
        let out = scratch("mint-bad");
        assert!(mint::emit(&mirror, 108, &mint::parse_burns(&burns_file).unwrap(), &out).is_err(), "{name}");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0, "{name}");
    }
    // before the burn is folded there is nothing to mint
    let at_107 = Resume { height: 107, attested_crossouts: None, expect_digest: None };
    let early = relay::rebuild(&dep(), &src(&chain), Some(&log), &at_107).unwrap();
    assert!(mint::emit(&early, 107, &burns, &scratch("mint-early")).is_err());
}

// ── relay: steps that stop inside a block, and steps that only take in the log ──

/// Forty cross-outs minted in one block and all forty notes spent by one transaction in the next: far more witness
/// than transaction bytes, so a byte limit cuts both blocks inside, and the log entries need steps of their own.
#[test]
fn a_block_whose_witnesses_do_not_fit_is_cut_inside_and_a_log_backlog_gets_its_own_steps() {
    let auth = xonly(&AUTH_SEED);
    let n = 40u8;
    let entries: Vec<CrossOutEntry> = (0..n).map(|i| entry([0x80 + i; 32], UNITS + i as u64, &auth, EARLIER)).collect();
    let log = write_log(CHAIN, &GATE, &entries, T0 as u64 + 10_000);
    let mut chain = Chain::new("cut");
    for _ in 0..6 {
        chain.push(T0, vec![]);
    }
    let mints: Vec<Vec<u8>> = entries.iter().enumerate().map(|(i, e)| mint_tx(e, &auth, i as u8 + 1)).collect();
    let spent: Vec<([u8; 32], u32)> = mints.iter().map(|t| (bitcoin::compute_txid(t).unwrap(), 0)).collect();
    chain.push(T0, mints);
    chain.push(T0, vec![tx(&spent, &[(546, p2tr(&[0x66; 32]))], None)]);
    chain.push(T0, vec![]);

    let (out, r) = relay_run(&dep(), &chain, Some(&log), &from_genesis(), 109, &limits(DEFAULT_MAX_STEP_BYTES));
    let whole = r.unwrap();
    assert_eq!(check_run(&out).0, ["blocks"]);
    let pv = &whole["steps"][0]["public_values"];
    assert_eq!(pv["crossOutCount"], 40);
    assert!(whole["steps"][0]["ziren_input_bytes"].as_u64().unwrap() > 300_000, "the witnesses dominate");

    let (out, r) = relay_run(&dep(), &chain, Some(&log), &from_genesis(), 109, &limits(40_000));
    let cut = r.unwrap();
    let (kinds, end) = check_run(&out);
    assert_eq!(end, whole["end"]["digest"].as_str().unwrap(), "the same state, however it was cut");
    let steps = cut["steps"].as_array().unwrap();
    for word in ["newDigest", "bitcoinTipHash", "bitcoinHeight", "bitcoinPoolRoot", "bitcoinBurnRoot", "crossOutCount", "crossOutHash", "crossOutCutoff"] {
        assert_eq!(steps.last().unwrap()["public_values"][word], pv[word], "the last step commits the same {word}");
    }
    let count = |k: &str| kinds.iter().filter(|x| *x == k).count();
    // 40 entries of 2,328 bytes do not fit one 40,000-byte step: two steps take 16 each and read no block, and the step
    // that reads block 106 (the first whose cutoff reaches the entries) takes the last 8
    assert_eq!(count("log"), 2, "{kinds:?}");
    let taken: Vec<u64> = steps.iter().map(|s| s["public_values"]["crossOutCount"].as_u64().unwrap()).collect();
    assert_eq!(taken[..4], [0, 16, 32, 40]);
    assert!(steps[1]["first_height"].is_null() && steps[1]["blocks_read"] == 0 && steps[1]["public_values"]["crossOutCutoff"] == 0);
    assert!(count("partial") >= 6, "{kinds:?}");
    // a part of block 108 that resumes inside the spending transaction, with spends already found there
    let inside = steps.iter().filter(|s| s["first_height"] == 108 && s["resumed_at"][0] == 1 && s["resumed_at"][1].as_u64().unwrap() > 0).count();
    assert!(inside >= 1, "a step resumed inside the forty-input transaction");
    // partial steps commit zero roots and name their block; the step that finishes a block commits them
    for s in steps {
        let zero = s["public_values"]["bitcoinPoolRoot"] == hex0x(&[0u8; 32]);
        assert_eq!(zero, s["kind"] != "blocks");
        assert_eq!(s["gate"]["ends_on_block_boundary"], !zero);
    }
    // every proof of a block carries all its transactions: the parts of block 107 each carry its 41
    assert!(steps.iter().filter(|s| s["first_height"] == 107 && s["kind"] == "partial").all(|s| s["transactions_carried"] == 41));

    // a limit below the block's own transactions cannot be met by cutting, and the tool says so
    let (out, r) = relay_run(&dep(), &chain, Some(&log), &from_genesis(), 109, &limits(9_000));
    let why = r.unwrap_err();
    assert!(why.contains("block 107 does not fit a step of 9000 bytes") && why.contains("carries all of its transactions"), "{why}");
    let m = read_json(&out.join("manifest.json"));
    assert_eq!((m["complete"].as_bool(), m["end"]["height"].as_u64()), (Some(false), Some(106)));
    assert!(m["stopped"].as_str().unwrap().contains("block 107"));
    check_run(&out);
}

#[test]
fn an_input_budget_cuts_inside_a_block_and_the_parts_end_where_one_step_does() {
    let mut chain = Chain::new("inputs");
    for b in 0..3u8 {
        let others = (0..3u8).map(|t| tx(&[([b * 16 + t; 32], 0), ([b * 16 + t; 32], 1), ([b * 16 + t; 32], 2), ([b * 16 + t; 32], 3)], &[(546, p2tr(&[0x55; 32]))], None)).collect();
        chain.push(T0, others);
    }
    let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 103, &limits(DEFAULT_MAX_STEP_BYTES));
    let whole = r.unwrap();
    check_run(&out);
    for budget in [1u64, 2, 5, 12, 13, 14, 30] {
        let (out, r) = relay_run(&dep(), &chain, None, &from_genesis(), 103, &Limits { max_step_inputs: Some(budget), ..limits(DEFAULT_MAX_STEP_BYTES) });
        let m = r.unwrap();
        let (kinds, end) = check_run(&out);
        assert_eq!(end, whole["end"]["digest"].as_str().unwrap(), "budget {budget}");
        let steps = m["steps"].as_array().unwrap();
        assert!(steps.iter().all(|s| s["inputs_scanned"].as_u64().unwrap() <= budget), "budget {budget}");
        assert_eq!(steps.iter().map(|s| s["inputs_scanned"].as_u64().unwrap()).sum::<u64>(), 39, "every input is scanned once (13 a block), budget {budget}");
        // a block has 13 inputs: a budget below that cuts inside, one of 13 or more does not
        assert_eq!(kinds.iter().any(|k| k == "partial"), budget < 13, "budget {budget}: {kinds:?}");
        if budget >= 13 {
            assert_eq!(kinds.len(), if budget >= 26 { 2 } else { 3 });
        }
    }
    assert_eq!(relay::stops_after(&[1, 2], None), [((0, 1), 1), ((1, 0), 1), ((1, 1), 2), ((1, 2), 3)]);
    assert_eq!(relay::stops_after(&[1, 2], Some((1, 1))), [((1, 2), 3)]);
    assert_eq!(relay::stops_after(&[1, 2], Some((1, 2))), []);
}

/// A prover may take in more of the log than its blocks need; the gate's `attestedCrossOutCount` then says how much, and
/// the mirror is rebuilt to that state.
#[test]
fn a_state_that_took_in_more_of_the_log_is_rebuilt_from_the_gates_count() {
    let auth = xonly(&AUTH_SEED);
    let entries = [entry([0x77; 32], UNITS, &auth, EARLIER), entry([0x78; 32], UNITS, &auth, T0 as u64 + 5_000)];
    let log = write_log(CHAIN, &GATE, &entries, T0 as u64 + 10_000);
    let mut chain = Chain::new("more-log");
    for _ in 0..7 {
        chain.push(T0, vec![]);
    }
    // the other prover, with the assembler itself: block by block, the last one taking both entries in
    let mut asm = GateAssembler::new(CHAIN, GATE, GENESIS);
    entries.iter().for_each(|e| asm.record_crossout(*e));
    for (i, b) in chain.blocks.iter().enumerate() {
        let h = 101 + i as u64;
        if i == 6 {
            asm.assemble_relay_through(&mut StreamWriter::new(), 2, h, std::slice::from_ref(b));
        } else {
            asm.assemble_relay(&mut StreamWriter::new(), h, std::slice::from_ref(b));
        }
    }
    let theirs = asm.state.digest();
    let with = |n: Option<u64>| relay::rebuild(&dep(), &src(&chain), Some(&log), &Resume { height: 107, attested_crossouts: n, expect_digest: Some(theirs) });
    assert!(with(None).err().unwrap().contains("not the expected"), "by the blocks alone only one entry is taken in");
    assert!(with(Some(1)).is_err());
    assert_eq!(with(Some(2)).unwrap().asm.state.crossout_count, 2);
    assert!(with(Some(3)).err().unwrap().contains("fewer than the 3"));
    assert!(relay::rebuild(&dep(), &src(&chain), Some(&log), &Resume { height: 107, attested_crossouts: Some(0), expect_digest: None })
        .err()
        .unwrap()
        .contains("already take in 1"));
}

// ── wrong inputs ──

#[test]
fn a_wrong_block_stops_the_run_with_its_reason_and_gets_no_step() {
    let auth = xonly(&AUTH_SEED);
    let build = |name: &str| {
        let mut chain = Chain::new(name);
        for i in 0..6u8 {
            chain.push(T0, vec![tx(&[([0x40 + i; 32], 0)], &[(546, p2tr(&auth))], None), tx(&[([0x50 + i; 32], 0)], &[(546, p2tr(&auth))], None)]);
        }
        chain
    };
    // what a run is left with after a block at `bad` was refused: the blocks before it in steps, nothing for it
    let refused = |chain: &Chain, bad: u64, why: &str| {
        let (out, r) = relay_run(&dep(), chain, None, &from_genesis(), 106, &limits(DEFAULT_MAX_STEP_BYTES));
        let e = r.unwrap_err();
        assert!(e.contains(why) && e.contains(&format!("{bad}")), "{e}");
        let m = read_json(&out.join("manifest.json"));
        assert_eq!(m["complete"], false);
        assert_eq!(m["stopped"], e);
        assert_eq!(m["end"]["height"], bad - 1, "the state stands before the refused block");
        assert_eq!(step_files(&out), m["steps"].as_array().unwrap().len());
        assert!(m["steps"].as_array().unwrap().iter().all(|s| s["last_height"].as_u64().map_or(true, |h| h < bad)), "no step reads the refused block");
        check_run(&out);
        // and the same blocks, rebuilt, are refused too: nothing is rebuilt past a wrong block
        assert!(relay::rebuild(&dep(), &src(chain), None, &Resume { height: 106, attested_crossouts: None, expect_digest: None }).err().unwrap().contains(why));
    };

    // two block files swapped: block 103's file holds block 104
    let chain = build("order");
    let (a, b) = (std::fs::read(chain.file(103)).unwrap(), std::fs::read(chain.file(104)).unwrap());
    std::fs::write(chain.file(103), b).unwrap();
    std::fs::write(chain.file(104), a).unwrap();
    refused(&chain, 103, "does not connect");

    // a transaction removed from block 104 (the header kept)
    let chain = build("removed");
    let mut short = chain.blocks[3].clone();
    short.txs.pop();
    std::fs::write(chain.file(104), serialize_block(&short)).unwrap();
    refused(&chain, 104, "not the complete block");

    // two transactions of block 102 swapped
    let chain = build("swapped");
    let mut swapped = chain.blocks[1].clone();
    swapped.txs.swap(1, 2);
    std::fs::write(chain.file(102), serialize_block(&swapped)).unwrap();
    refused(&chain, 102, "not the complete block");

    // a header that names another block before it
    let chain = build("link");
    let mut raw = std::fs::read(chain.file(105)).unwrap();
    raw[10] ^= 1;
    std::fs::write(chain.file(105), raw).unwrap();
    refused(&chain, 105, "does not connect");

    // a header without its proof of work (a nonce under which the hash is over the target)
    let chain = build("pow");
    let mut b = chain.blocks[2].clone();
    let nonce = (0u32..).find(|n| {
        b.header[76..80].copy_from_slice(&n.to_le_bytes());
        bitcoin::verify_header_chain(&[b.header.as_slice()]).is_none()
    });
    assert!(nonce.is_some());
    std::fs::write(chain.file(103), serialize_block(&b)).unwrap();
    refused(&chain, 103, "proof of work");

    // a witness byte changed: the txid root still matches, the witness commitment does not
    let chain = build("witness");
    let mut b = chain.blocks[4].clone();
    let at = b.txs[1].len() - 10;
    b.txs[1][at] ^= 1;
    assert_eq!(bitcoin::compute_txid(&b.txs[1]), bitcoin::compute_txid(&chain.blocks[4].txs[1]));
    std::fs::write(chain.file(105), serialize_block(&b)).unwrap();
    refused(&chain, 105, "witness commitment");

    // a file cut short, and a missing file
    let chain = build("short");
    let raw = std::fs::read(chain.file(104)).unwrap();
    std::fs::write(chain.file(104), &raw[..raw.len() - 3]).unwrap();
    refused(&chain, 104, "cut short");
    let chain = build("missing");
    std::fs::remove_file(chain.file(106)).unwrap();
    refused(&chain, 106, "no file");

    // the first block must follow the genesis anchor when it is given
    let chain = build("anchor");
    let other = Deployment { genesis_anchor: Some([0xab; 32]), ..dep() };
    let (out, r) = relay_run(&other, &chain, None, &from_genesis(), 106, &limits(DEFAULT_MAX_STEP_BYTES));
    assert!(r.unwrap_err().contains("block 101 does not connect"));
    assert_eq!(step_files(&out), 0);
    let off = Deployment { genesis_digest: Some([1; 32]), ..dep() };
    assert!(relay::rebuild(&off, &src(&chain), None, &from_genesis()).err().unwrap().contains("--genesis-digest"));
}

// ── the log, from a node ──

fn word_of(n: u64) -> String {
    format!("0x{n:064x}")
}

/// A node that holds the one cross-out of tests/fixtures/fork-crossout.json: what an Ethereum node answers for the
/// calls `log` makes, with the gate's count and running hash as the fork's gate returned them.
fn fork_node(fx: &Value, gate_hash: String, through: u64) -> String {
    let fx = fx.clone();
    let block = fx["block"].as_u64().unwrap();
    let time: u64 = fx["time"].as_str().unwrap().parse().unwrap();
    let units: u64 = fx["units"].as_str().unwrap().parse().unwrap();
    let block_hash = format!("0x{}", "5b".repeat(32));
    let selector = |sig: &str| hex::encode(&keccak_bytes(sig.as_bytes())[..4]);
    rpc_server(move |method, p| match method {
        "eth_chainId" => Ok(json!("0x1")),
        "eth_getCode" => Ok(json!("0x6001")),
        "eth_getBlockByNumber" => {
            let tag = p[0].as_str().unwrap();
            if tag == "finalized" {
                Ok(json!({ "number": format!("0x{:x}", block + 10), "hash": format!("0x{}", "ee".repeat(32)), "timestamp": format!("0x{through:x}") }))
            } else if tag == format!("0x{block:x}") {
                Ok(json!({ "number": tag, "hash": block_hash, "timestamp": format!("0x{time:x}") }))
            } else {
                Err(format!("unexpected block {tag}"))
            }
        }
        "eth_getLogs" => {
            let f = &p[0];
            assert_eq!(f["address"].as_str().unwrap().to_lowercase(), fx["gate"].as_str().unwrap().to_lowercase());
            assert_eq!(f["topics"][0], hex0x(&keccak_bytes(ethlog::EVENT.as_bytes())));
            let n = |v: &Value| u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            if n(&f["fromBlock"]) <= block && block <= n(&f["toBlock"]) {
                let data = format!("{}{}", fx["destCommitment"].as_str().unwrap(), &word_of(units)[2..]);
                Ok(json!([{
                    "address": fx["gate"], "topics": [f["topics"][0], fx["claimId"], fx["bridgeId"]], "data": data,
                    "blockNumber": format!("0x{block:x}"), "blockHash": block_hash, "logIndex": "0x3", "transactionHash": fx["txHash"], "removed": false,
                }]))
            } else {
                Ok(json!([]))
            }
        }
        "eth_call" => {
            assert_eq!(p[1], format!("0x{:x}", block + 10), "the gate is read at the block the log was read to");
            let data = p[0]["data"].as_str().unwrap().trim_start_matches("0x").to_string();
            let is = |sig: &str| data.starts_with(&selector(sig));
            if is("crossOutCount()") {
                Ok(json!(word_of(1)))
            } else if is("crossOutHashAt(uint256)") {
                assert_eq!(&data[8..], &word_of(1)[2..]);
                Ok(json!(gate_hash))
            } else if is("attestedCrossOutCount()") {
                Ok(json!(word_of(0)))
            } else if is("knownReflectionDigest()") || is("lastReflectionBlockHash()") {
                Ok(json!(format!("0x{}", "77".repeat(32))))
            } else {
                Err(format!("unexpected call {data}"))
            }
        }
        other => Err(format!("unexpected method {other}")),
    })
}

#[test]
fn the_log_read_from_a_node_is_the_gates_own_and_drives_the_relay() {
    let fx = read_json(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fork-crossout.json"));
    let gate: [u8; 20] = bridge_operator::util::unhex_n(fx["gate"].as_str().unwrap(), "gate").unwrap();
    let time: u64 = fx["time"].as_str().unwrap().parse().unwrap();
    let block = fx["block"].as_u64().unwrap();
    let hash_at_1 = fx["hashAt1"].as_str().unwrap().to_string();

    let read = |node: &str, chain: u64| ethlog::read_from_chain(&Rpc::new(node).unwrap(), chain, &gate, block - 5, "finalized", 3);
    let v = read(&fork_node(&fx, hash_at_1.clone(), time + 3600), 1).expect("the log reads");
    assert_eq!((v["cross_out_count"].as_u64(), v["to_block"].as_u64(), v["complete_through_time"].as_u64()), (Some(1), Some(block + 10), Some(time + 3600)));
    assert_eq!(v["cross_out_hash"].as_str().unwrap(), hash_at_1, "the running hash of the entries is the fork gate's crossOutHashAt(1)");
    let e = &v["entries"][0];
    assert_eq!((&e["claim_id"], &e["dest_commitment"], &e["bridge_id"]), (&fx["claimId"], &fx["destCommitment"], &fx["bridgeId"]));
    assert_eq!((e["units"].as_str(), e["time"].as_str()), (fx["units"].as_str(), fx["time"].as_str()), "the time is the block's timestamp");

    // a gate whose hash differs (an entry changed, another time, another gate) and a node on another chain are refused
    assert!(read(&fork_node(&fx, format!("0x{}", "12".repeat(32)), time + 3600), 1).unwrap_err().contains("do not hash to the gate's crossOutHashAt(1)"));
    assert!(read(&fork_node(&fx, hash_at_1.clone(), time + 3600), 5).unwrap_err().contains("chain 1"));

    // the file drives the relay: the wallet's own 0x6F transaction from the fork, in a block, mints the note
    let file = scratch("fork-log").join("log.json");
    std::fs::write(&file, v.to_string()).unwrap();
    let log = ethlog::load(&file, 1, &gate).unwrap();
    assert!(ethlog::load(&file, 1, &GATE).is_err() && ethlog::load(&file, 5, &gate).is_err(), "a log is for one gate");
    let d = Deployment { chain_id: 1, gate, genesis_height: GENESIS, genesis_anchor: Some(ANCHOR), genesis_digest: None };
    let at = (time + 600) as u32;
    let mut chain = Chain::new("fork");
    for _ in 0..6 {
        chain.push(at, vec![]);
    }
    chain.push(at, vec![hex::decode(fx["mintTx"].as_str().unwrap()).unwrap()]);
    let (out, r) = relay_run(&d, &chain, Some(&log), &from_genesis(), 107, &limits(DEFAULT_MAX_STEP_BYTES));
    let m = r.unwrap();
    check_run(&out);
    let dest: [u8; 32] = bridge_operator::util::unhex_n(fx["destCommitment"].as_str().unwrap(), "dest").unwrap();
    assert_eq!(m["steps"][0]["public_values"]["bitcoinPoolRoot"], hex0x(&keccak_merkle_root(&[dest])), "the minted note is the destination the gate recorded");
    assert_eq!(m["steps"][0]["public_values"]["crossOutHash"].as_str().unwrap(), hash_at_1);

    // a log read to an Ethereum block that is not late enough for the blocks' cutoff is refused: an entry might be missing
    let v = read(&fork_node(&fx, hash_at_1, time + 120), 1).unwrap();
    std::fs::write(&file, v.to_string()).unwrap();
    let early = ethlog::load(&file, 1, &gate).unwrap();
    let (out, r) = relay_run(&d, &chain, Some(&early), &from_genesis(), 107, &limits(DEFAULT_MAX_STEP_BYTES));
    assert!(r.unwrap_err().contains("complete only for times below"));
    assert_eq!(step_files(&out), 0);

    // a file whose entries were changed no longer hashes to its own cross_out_hash
    let mut changed = v.clone();
    changed["entries"][0]["units"] = json!("10000001");
    std::fs::write(&file, changed.to_string()).unwrap();
    assert!(ethlog::load(&file, 1, &gate).err().unwrap().contains("do not hash"));
}

// ── blocks from a node ──

#[test]
fn blocks_come_from_a_bitcoind_and_are_kept_in_the_directory() {
    let mut chain = Chain::new("node-chain");
    for i in 0..4u8 {
        chain.push(T0, vec![tx(&[([0x60 + i; 32], 0)], &[(546, p2tr(&[0x55; 32]))], None)]);
    }
    let blocks_by_height: Vec<Vec<u8>> = chain.blocks.iter().map(serialize_block).collect();
    let name = |raw: &[u8]| blocks::shown(&bitcoin::double_sha256(&raw[..80]));
    let node = |lie: bool| {
        let all = blocks_by_height.clone();
        rpc_server(move |method, p| {
            let find = |hash: &str| all.iter().position(|b| name(b) == hash).ok_or_else(|| "Block not found".to_string());
            match method {
                "getblockhash" => p[0].as_u64().and_then(|h| all.get((h as usize).wrapping_sub(101))).map(|b| json!(name(b))).ok_or_else(|| "Block height out of range".to_string()),
                "getblock" => {
                    assert_eq!(p[1], 0, "the raw block is asked for");
                    let i = find(p[0].as_str().unwrap())?;
                    Ok(json!(hex::encode(&all[if lie { (i + 1) % all.len() } else { i }])))
                }
                "getblockheader" => {
                    assert_eq!(p[1], false);
                    Ok(json!(hex::encode(&all[find(p[0].as_str().unwrap())?][..80])))
                }
                other => Err(format!("unexpected method {other}")),
            }
        })
    };
    let dir = scratch("node-cache");
    let from_node = BlockSource { dir: Some(dir.clone()), rpc: Some(Rpc::new(&node(false)).unwrap()) };
    let m = relay::rebuild(&dep(), &from_node, None, &Resume { height: 104, attested_crossouts: None, expect_digest: None }).unwrap();
    for h in 101..=104u64 {
        assert_eq!(std::fs::read(dir.join(format!("{h}.bin"))).unwrap(), blocks_by_height[h as usize - 101], "block {h} is kept as the node gave it");
    }
    // the kept files alone give the same state
    let mut offline = relay::rebuild(&dep(), &BlockSource { dir: Some(dir.clone()), rpc: None }, None, &Resume { height: 104, attested_crossouts: None, expect_digest: None }).unwrap();
    let mut m = m;
    assert_eq!(m.asm.state.digest(), offline.asm.state.digest());
    // a height the node does not have is the node's error, by name
    assert!(from_node.block(105).unwrap_err().contains("getblockhash"));

    // headers for `advanceTip`, from the node alone, and from the files alone: the same bytes
    let headers = blocks::header_run(&BlockSource { dir: None, rpc: Some(Rpc::new(&node(false)).unwrap()) }, 101, 104).unwrap();
    assert_eq!(headers, chain.blocks.iter().map(|b| b.header.clone()).collect::<Vec<_>>());
    assert_eq!(blocks::header_run(&BlockSource { dir: Some(dir.clone()), rpc: None }, 101, 104).unwrap(), headers);
    assert!(blocks::header_run(&BlockSource { dir: Some(dir.clone()), rpc: None }, 101, 105).unwrap_err().contains("no file"));

    // a node that answers with another block than the one asked for is refused, and nothing is kept
    let dir = scratch("node-lie");
    let lying = BlockSource { dir: Some(dir.clone()), rpc: Some(Rpc::new(&node(true)).unwrap()) };
    assert!(lying.block(101).unwrap_err().contains("another block"));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

// ── the command line ──

fn tool(args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_bridge-operator")).args(args).env_remove("BITCOIN_RPC_URL").output().expect("the tool runs");
    (o.status.code().expect("an exit code"), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn the_command_line_runs_each_command() {
    let (chain, log, request, _) = round_trip();
    let (dir, gate, anchor, log) = (chain.dir.to_str().unwrap(), hex0x(&GATE), hex0x(&ANCHOR), log.to_str().unwrap().to_string());
    let state = ["--gate-chain-id", "1", "--gate-address", &gate, "--genesis-height", "100", "--genesis-anchor", &anchor, "--blocks-dir", dir, "--log", &log];

    // relay: two steps of four blocks
    let out = scratch("cli-relay");
    let mut a = vec!["relay"];
    a.extend(state);
    a.extend(["--to-height", "108", "--out", out.to_str().unwrap(), "--max-step-blocks", "4"]);
    let (code, stdout, stderr) = tool(&a);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("2 steps written") && stdout.matches("public values match").count() == 2, "{stdout}");
    let (kinds, end) = check_run(&out);
    assert_eq!(kinds, ["blocks", "blocks"]);
    // the same command again does not write over the run
    let (code, _, stderr) = tool(&a);
    assert_eq!(code, 1);
    assert!(stderr.starts_with("bridge-operator: refused: ") && stderr.contains("already holds a run"), "{stderr}");

    // a later run from where the first step ended, held to its digest
    let out2 = scratch("cli-relay-2");
    let mid = read_json(&out.join("manifest.json"))["steps"][0]["public_values"]["newDigest"].as_str().unwrap().to_string();
    let mut a = vec!["relay"];
    a.extend(state);
    a.extend(["--to-height", "108", "--out", out2.to_str().unwrap(), "--resume-height", "104", "--expect-digest", &mid]);
    let (code, stdout, stderr) = tool(&a);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("mirror rebuilt: 4 blocks from height 100"), "{stdout}");
    assert_eq!(check_run(&out2).1, end);

    // mint: the burn of block 108, with the state held to the digest the relay run ended on
    let burns = scratch("cli-burns").join("burns.json");
    std::fs::write(&burns, json!([request]).to_string()).unwrap();
    let mint_out = scratch("cli-mint");
    let mut a = vec!["mint"];
    a.extend(state);
    a.extend(["--at-height", "108", "--expect-digest", &end, "--burns", burns.to_str().unwrap(), "--out", mint_out.to_str().unwrap()]);
    let (code, stdout, stderr) = tool(&a);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("mint stream for 1 burns") && stdout.contains("public values match"), "{stdout}");
    let got = mint::replay_mint_file(&mint_out.join("mint.stream")).unwrap();
    assert_eq!(hex::encode(&got), std::fs::read_to_string(mint_out.join("mint.pv.hex")).unwrap().trim());
    let last = &read_json(&out.join("manifest.json"))["steps"][1]["public_values"];
    let mm = read_json(&mint_out.join("manifest.json"));
    assert_eq!((&mm["bitcoinBurnRoot"], &mm["bitcoinPoolRoot"]), (&last["bitcoinBurnRoot"], &last["bitcoinPoolRoot"]), "the mint is against the roots the relay committed");

    // headers: the argument of advanceTip, five headers a call
    let (code, stdout, stderr) = tool(&["headers", "--from-height", "101", "--to-height", "108", "--blocks-dir", dir, "--per-call", "5"]);
    assert_eq!(code, 0, "{stderr}");
    let all: Vec<u8> = chain.blocks.iter().flat_map(|b| b.header.clone()).collect();
    assert_eq!(stdout.lines().collect::<Vec<_>>(), [format!("0x{}", hex::encode(&all[..400])), format!("0x{}", hex::encode(&all[400..]))]);
    assert!(stderr.contains("8 headers, heights 101..108") && stderr.contains(&hex::encode(ANCHOR)), "{stderr}");

    // log: from the stand-in node into a file `relay` loads
    let fx = read_json(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fork-crossout.json"));
    let time: u64 = fx["time"].as_str().unwrap().parse().unwrap();
    let node = fork_node(&fx, fx["hashAt1"].as_str().unwrap().to_string(), time + 3600);
    let file = scratch("cli-log").join("log.json");
    let from = (fx["block"].as_u64().unwrap() - 5).to_string();
    let (code, stdout, stderr) =
        tool(&["log", "--eth-rpc", &node, "--gate-chain-id", "1", "--gate-address", fx["gate"].as_str().unwrap(), "--from-block", &from, "--out", file.to_str().unwrap(), "--chunk", "4"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.starts_with("1 entries through Ethereum block"), "{stdout}");
    assert!(!stdout.contains("secret") && !stderr.contains("secret"), "the node's password is not printed");
    let fork_gate: [u8; 20] = bridge_operator::util::unhex_n(fx["gate"].as_str().unwrap(), "gate").unwrap();
    assert_eq!(ethlog::load(&file, 1, &fork_gate).unwrap().entries.len(), 1);
    assert_eq!(read_json(&file)["cross_out_hash"], fx["hashAt1"]);

    // mistakes on the command line
    assert_eq!(tool(&[]).0, 2);
    let (code, _, stderr) = tool(&["relay", "--bogus", "1"]);
    assert!(code == 1 && stderr.contains("unknown option --bogus"), "{stderr}");
    let (code, _, stderr) = tool(&["headers", "--from-height", "101", "--to-height", "108"]);
    assert!(code == 1 && stderr.contains("no block source"), "{stderr}");
    let (code, _, stderr) = tool(&["headers", "--from-height", "101", "--to-height", "109", "--blocks-dir", dir]);
    assert!(code == 1 && stderr.contains("no file"), "{stderr}");
    let (code, _, stderr) = tool(&["relay", "--gate-chain-id", "1", "--gate-address", &gate, "--genesis-height", "100", "--blocks-dir", dir, "--out", "/nonexistent/x", "--to-height", "108", "--max-step-bytes", "300000000"]);
    assert!(code == 1 && stderr.contains("above the Ziren guest's input region"), "{stderr}");
}
