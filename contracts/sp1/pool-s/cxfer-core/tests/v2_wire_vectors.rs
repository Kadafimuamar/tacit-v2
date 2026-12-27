//! The V2 Bitcoin wire, from the wallet's side: full transactions built by dapp/pool-v2/btc-envelopes.js for the 0x2B burn, the
//! 0x39 bound transfer and the 0x6F cross-out mint, read back with this crate's own parsers and authorization checks. The JS test
//! tests/pool-v2-btc-envelopes.test.mjs writes tests/v2_wire/*.json (with V2_WIRE_WRITE=1) and fails when they are not current.
//!
//! Burns are judged by the relay's own `tx_burns` over the live notes each transaction spends, as the vin scan detects them.
//! 0x39 transfers by the relay's checks in the order `fold_envelope` runs them: the signed envelope at input 0, the canonical
//! P2TR outputs (`bound_output_auths`), `note_inputs_sign_whole_tx`, `bound_transfer_authorized` and
//! `verify_cxfer_bound_conservation`. 0x6F mints by the parser and output 0's P2TR key.
use cxfer_core::bitcoin;
use cxfer_core::gate_relay::{bound_output_auths, bound_transfer_authorized, tx_burns, TxSpends, MAX_BURN_SIG_CHECKS};
use cxfer_core::gate_scan::gate_chain_binding;
use cxfer_core::{
    btc_note_leaf, btc_note_leaf_bound, canonical_output_vout, compressed_xy, from_affine_xy, nullifier, outpoint_key,
    pedersen_commit_xy, verify_cxfer_bound_conservation, DetectedSpend, Point,
};
use serde_json::Value;

const BURN: &str = include_str!("v2_wire/burn.json");
const BOUND: &str = include_str!("v2_wire/bound.json");
const MINT: &str = include_str!("v2_wire/mint.json");

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}
fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}
fn b33(v: &Value) -> [u8; 33] {
    bytes(v).try_into().expect("33 bytes")
}
fn load(s: &str) -> Value {
    serde_json::from_str(s).expect("vector json")
}

/// The deployment binding the vectors were made for, re-derived from (chain id, gate address).
fn chain_binding(file: &Value) -> [u8; 32] {
    let chain_id: u64 = file["chainId"].as_str().unwrap().parse().unwrap();
    let gate: [u8; 20] = bytes(&file["gate"]).try_into().unwrap();
    let cb = gate_chain_binding(chain_id, &gate);
    assert_eq!(cb, b32(&file["chainBinding"]), "the JS chain binding is the gate's");
    cb
}

/// The checks every vector shares: the txid, the inputs, and the envelopes on input 0 and on every input.
fn check_tx(name: &str, v: &Value) -> Vec<u8> {
    let tx = bytes(&v["hex"]);
    let mut txid = bitcoin::compute_txid(&tx).unwrap_or_else(|| panic!("{name}: txid"));
    txid.reverse();
    assert_eq!(hex::encode(txid), v["txid"].as_str().unwrap(), "{name}: txid");
    let inputs = bitcoin::extract_inputs(&tx).unwrap_or_else(|| panic!("{name}: inputs"));
    let want = v["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), want.len(), "{name}: input count");
    for (got, w) in inputs.iter().zip(want) {
        assert_eq!(got.0, b32(&w["txidRaw"]), "{name}: input txid");
        assert_eq!(got.1 as u64, w["vout"].as_u64().unwrap(), "{name}: input vout");
    }
    let mut envs: Vec<String> = Vec::new();
    bitcoin::for_each_taproot_envelope(&tx, |e| {
        envs.push(hex::encode(e));
        true
    });
    let want_envs: Vec<String> =
        v["envelopes"].as_array().unwrap().iter().map(|e| e["payload"].as_str().unwrap().to_string()).collect();
    assert_eq!(envs, want_envs, "{name}: the envelopes, in input order");
    let at0 = bitcoin::extract_taproot_envelope(&tx).map(hex::encode);
    assert_eq!(at0.as_deref(), v["input0Envelope"].as_str(), "{name}: input 0's envelope");
    if let Some(commit) = v["commitHex"].as_str() {
        let commit_tx = hex::decode(commit).unwrap();
        let commit_txid = bitcoin::compute_txid(&commit_tx).unwrap_or_else(|| panic!("{name}: commit txid"));
        assert!(inputs.iter().any(|i| i.0 == commit_txid), "{name}: the reveal spends an output of its commit transaction");
    }
    tx
}

/// A live note the transaction spends, as the relay's vin scan would detect it. The nullifier is derived here, from the note's
/// fields, and must equal the one the wallet computed.
fn spend_of(name: &str, n: &Value, cb: &[u8; 32]) -> DetectedSpend {
    let (asset, cx, cy, auth_key) = (b32(&n["asset"]), b32(&n["cx"]), b32(&n["cy"]), b32(&n["authKey"]));
    let bound = n["bound"].as_u64().unwrap() as u8;
    let leaf = if bound == 1 { btc_note_leaf_bound(&asset, &cx, &cy, &auth_key, cb) } else { btc_note_leaf(&asset, &cx, &cy, &auth_key) };
    let nu = nullifier(&leaf);
    assert_eq!(nu, b32(&n["nullifier"]), "{name}: the wallet's nullifier is the relay's");
    let prev_txid = b32(&n["prevTxidRaw"]);
    let prev_vout = n["prevVout"].as_u64().unwrap() as u32;
    DetectedSpend {
        outpoint: outpoint_key(&prev_txid, prev_vout),
        nu,
        prev_txid,
        prev_vout,
        cx,
        cy,
        asset,
        auth_key,
        bound,
        vin_index: n["vin"].as_u64().unwrap() as usize,
    }
}

/// What the relay records for a transaction that spends `spends` (in vin order): whether every note input signs the whole
/// transaction, and the destination each note is burned to by `tx_burns`.
fn relay_burns(tx: &[u8], spends: &[DetectedSpend], cb: &[u8; 32]) -> (bool, Vec<Option<[u8; 32]>>) {
    let vins: Vec<usize> = spends.iter().map(|s| s.vin_index).collect();
    let whole = bitcoin::note_inputs_sign_whole_tx(tx, &vins);
    let mut spent = TxSpends::default();
    for s in spends {
        spent.push(s.clone());
    }
    let mut burned: Vec<Option<[u8; 32]>> = vec![None; spends.len()];
    for (j, dest, target) in tx_burns(tx, &spent, cb) {
        assert_eq!(target, *cb, "a burn targets this deployment");
        assert!(burned[j].is_none(), "one burn per note");
        burned[j] = Some(dest);
    }
    if !whole {
        assert!(burned.iter().all(|b| b.is_none()), "no burn when a note input does not sign the whole transaction");
    }
    (whole, burned)
}

#[test]
fn burn_vectors_parse_and_burn_as_the_wallet_says() {
    let f = load(BURN);
    let cb = chain_binding(&f);
    let vectors = f["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 8, "the burn vectors are all there");
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let tx = check_tx(name, v);
        let spends: Vec<DetectedSpend> = v["notes"].as_array().unwrap().iter().map(|n| spend_of(name, n, &cb)).collect();
        // every envelope is a well-formed 225-byte 0x2B for this deployment
        for e in v["envelopes"].as_array().unwrap() {
            let env = bytes(&e["payload"]);
            let (_asset, _nu, _dest, target, _sig) = bitcoin::parse_burn_envelope(&env).unwrap_or_else(|| panic!("{name}: a 0x2B parses"));
            assert_eq!(env.len(), bitcoin::BURN_ENVELOPE_LEN);
            assert_eq!(target, cb, "{name}: target");
            assert!(bitcoin::parse_burn_envelope(&env[..bitcoin::BURN_BODY_LEN]).is_none(), "{name}: the unsigned body is refused");
        }
        let (whole, burned) = relay_burns(&tx, &spends, &cb);
        assert_eq!(whole, v["wholeTx"].as_bool().unwrap(), "{name}: every note input signs the whole tx");
        let want: Vec<Option<[u8; 32]>> =
            v["burned"].as_array().unwrap().iter().map(|d| if d.is_null() { None } else { Some(b32(d)) }).collect();
        assert_eq!(burned, want, "{name}: the notes burned and their destinations");
    }
    let by = |n: &str| vectors.iter().find(|v| v["name"].as_str() == Some(n)).unwrap_or_else(|| panic!("vector {n}"));
    assert!(by("burn_two")["burned"].as_array().unwrap().iter().all(|d| !d.is_null()), "a burn of two notes burns both");
    assert_eq!(by("burn_sixteen")["burned"].as_array().unwrap().len(), MAX_BURN_SIG_CHECKS as usize);
    assert_eq!(by("neg_burn_anyonecanpay")["wholeTx"].as_bool(), Some(false));
    assert!(by("neg_burn_decoy_only")["burned"][0].is_null());
}

/// Two spent notes can share a nullifier and asset (one commitment, key and asset): the burn of the second is found by its own
/// signature over its own outpoint, not lost to the first note with that nullifier.
#[test]
fn a_burn_is_found_past_an_earlier_note_with_the_same_nullifier() {
    let f = load(BURN);
    let cb = chain_binding(&f);
    let v = f["vectors"].as_array().unwrap().iter().find(|v| v["name"].as_str() == Some("burn_two")).expect("burn_two");
    let tx = check_tx("burn_two", v);
    let mut spends: Vec<DetectedSpend> = v["notes"].as_array().unwrap().iter().map(|n| spend_of("burn_two", n, &cb)).collect();
    assert_eq!(spends.len(), 2);
    let (_, honest) = relay_burns(&tx, &spends, &cb);
    assert!(honest.iter().all(|d| d.is_some()));
    // the first note now carries the second's nullifier and asset: its key and outpoint do not match the second's signature
    spends[0].nu = spends[1].nu;
    spends[0].asset = spends[1].asset;
    let (_, burned) = relay_burns(&tx, &spends, &cb);
    assert_eq!(burned[0], None, "the first note is not burned by an envelope it did not sign");
    assert_eq!(burned[1], honest[1], "the second note's burn is found past the first");
}

#[test]
fn bound_vectors_onboard_only_when_every_rule_holds() {
    let f = load(BOUND);
    let cb = chain_binding(&f);
    let asset = b32(&f["asset"]);
    let vectors = f["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 4, "the bound vectors are all there");
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let tx = check_tx(name, v);
        let spends: Vec<DetectedSpend> = v["notes"].as_array().unwrap().iter().map(|n| spend_of(name, n, &cb)).collect();
        let env = bitcoin::extract_taproot_envelope(&tx).unwrap_or_else(|| panic!("{name}: an envelope at input 0"));
        let ((target, env_asset, kernel_sig, commitments, range_proof), body_len, sigs) =
            bitcoin::parse_cxfer_bound_envelope_signed(&env).unwrap_or_else(|| panic!("{name}: a signed 0x39 parses"));
        assert_eq!(target, cb, "{name}: target");
        assert_eq!(env_asset, asset, "{name}: asset");
        assert_eq!(sigs.len(), spends.len(), "{name}: one signature per spent note");
        assert_eq!(body_len + 64 * sigs.len(), env.len(), "{name}: the signatures follow the body");
        assert!(bitcoin::parse_cxfer_bound_envelope(&env[..body_len]).is_some(), "{name}: the body alone is the unsigned 0x39");
        let want_outs: Vec<[u8; 33]> = f["outsCompressed"].as_array().unwrap().iter().map(b33).collect();
        assert_eq!(commitments, want_outs, "{name}: output commitments");
        // the kernel and the Bulletproofs+ range proof are the crate fixture's, over these note inputs
        let in_outpoints: Vec<([u8; 32], u32)> = spends.iter().map(|s| (s.prev_txid, s.prev_vout)).collect();
        let in_points: Vec<Point> = v["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                let (x, y) = compressed_xy(&b33(&n["commitment"])).expect("note commitment on the curve");
                from_affine_xy(&x, &y).expect("note point")
            })
            .collect();
        for (s, p) in spends.iter().zip(&in_points) {
            assert_eq!(from_affine_xy(&s.cx, &s.cy), Some(*p), "{name}: the note opening is its commitment");
        }
        assert!(
            verify_cxfer_bound_conservation(&env_asset, &in_outpoints, &in_points, &commitments, &range_proof, &kernel_sig),
            "{name}: conserves"
        );
        let vouts: Vec<u32> =
            (0..commitments.len()).map(|i| canonical_output_vout(0x39, i, commitments.len()).expect("canonical vout")).collect();
        assert_eq!(vouts, (0..commitments.len() as u32).collect::<Vec<_>>(), "{name}: output i at vout i");
        let vins: Vec<usize> = spends.iter().map(|s| s.vin_index).collect();
        assert_eq!(vins, (1..=spends.len()).collect::<Vec<_>>(), "{name}: the notes follow the carrier at input 0");
        let whole = bitcoin::note_inputs_sign_whole_tx(&tx, &vins);
        let auths = bound_output_auths(&tx, &vouts);
        let authorized = auths.as_ref().is_some_and(|a| bound_transfer_authorized(&spends, &cb, &env[..body_len], &sigs, a));
        let onboards = whole && authorized;
        assert_eq!(onboards, v["ruleWithoutKernel"].as_bool().unwrap(), "{name}: the relay's verdict (the kernel holds in every vector)");
        match v["outputKeys"].as_array() {
            Some(keys) => {
                let want: Vec<[u8; 32]> = keys.iter().map(b32).collect();
                assert_eq!(auths.as_deref(), Some(&want[..]), "{name}: the new notes' keys");
            }
            None => assert!(!onboards, "{name}: no keys for a transfer that does not onboard"),
        }
    }
    let by = |n: &str| vectors.iter().find(|v| v["name"].as_str() == Some(n)).unwrap_or_else(|| panic!("vector {n}"));
    assert_eq!(by("bound_two")["ruleWithoutKernel"].as_bool(), Some(true));
    for n in ["neg_bound_anyonecanpay", "neg_bound_foreign_signer", "neg_bound_output_not_p2tr"] {
        assert_eq!(by(n)["ruleWithoutKernel"].as_bool(), Some(false), "{n}");
    }
}

#[test]
fn mint_vectors_name_the_cross_out_note_at_output_0() {
    let f = load(MINT);
    let _cb = chain_binding(&f);
    let vectors = f["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 3, "the mint vectors are all there");
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let tx = check_tx(name, v);
        let (asset, claim, cx, cy, units) = (b32(&v["asset"]), b32(&v["claimId"]), b32(&v["cx"]), b32(&v["cy"]), v["units"].as_str().unwrap().parse::<u64>().unwrap());
        // the commitment is units·H with a zero blinding, and the gate's dest commitment is the note leaf at the cross-out key
        assert_eq!(pedersen_commit_xy(units, &[0u8; 32]), (cx, cy), "{name}: commitment = units·H");
        let dest_key = b32(&v["destKey"]);
        assert_eq!(btc_note_leaf(&asset, &cx, &cy, &dest_key), b32(&v["destCommitment"]), "{name}: dest commitment");
        // whatever input carries it, the envelope is the 169-byte 0x6F
        let env = bytes(&v["envelopes"][0]["payload"]);
        let (e_asset, e_claim, e_cx, e_cy, e_owner, e_units) =
            bitcoin::parse_crossout_mint_envelope(&env).unwrap_or_else(|| panic!("{name}: a 0x6F parses"));
        assert_eq!((e_asset, e_claim, e_cx, e_cy, e_owner, e_units), (asset, claim, cx, cy, [0u8; 32], units), "{name}: fields");
        let out0 = bitcoin::output_p2tr_xonly(&tx, 0);
        assert_eq!(out0, v["output0Key"].as_str().map(|_| b32(&v["output0Key"])), "{name}: output 0's key");
    }
    let by = |n: &str| vectors.iter().find(|v| v["name"].as_str() == Some(n)).unwrap_or_else(|| panic!("vector {n}"));
    let tx = |n: &str| bytes(&by(n)["hex"]);
    // the relay reads a 0x6F from input 0 and homes its note at output 0's P2TR key
    let mint = tx("mint");
    let env = bitcoin::extract_taproot_envelope(&mint).expect("mint: input 0 carries the envelope");
    assert!(bitcoin::parse_crossout_mint_envelope(&env).is_some());
    assert_eq!(bitcoin::output_p2tr_xonly(&mint, 0), Some(b32(&by("mint")["destKey"])));
    assert!(bitcoin::extract_taproot_envelope(&tx("neg_mint_on_input1")).is_none(), "a 0x6F on input 1 is not read");
    assert_eq!(bitcoin::output_p2tr_xonly(&tx("neg_mint_output0_not_p2tr"), 0), None, "a non-P2TR output 0 homes no note");
}
