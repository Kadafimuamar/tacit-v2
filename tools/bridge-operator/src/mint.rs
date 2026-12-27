//! `mint`: the mint guest's stream for a batch of burns, against the roots of the rebuilt mirror.

use crate::stream::{self, ziren_input_bytes, ZIREN_INPUT_REGION_BYTES};
use crate::util::{guarded, hex, hex0x, json_str, json_u64, sha256, unhex, unhex_n, write_atomic};
use cxfer_core::gate_mint::{encode_mint_pv, run_mint, verify_mints, POOL_MEMO_BYTES};
use cxfer_core::gate_mirror::BurnRequest;
use cxfer_core::gate_stream::{StreamReader, StreamWriter};
use serde_json::{json, Value};
use std::path::Path;

/// Reads the burn requests file: a JSON list, one object per burn, the fields of `cxfer_core::gate_mirror::BurnRequest`.
/// Byte fields are hex (`0x` optional), `spent_txid` in the byte order it has inside a transaction input (the reverse
/// of the txid as block explorers print it); `total_units` and `units_out` are numbers or decimal strings.
pub fn parse_burns(path: &Path) -> Result<Vec<BurnRequest>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not JSON ({e})", path.display()))?;
    let list = v.as_array().ok_or_else(|| format!("{}: not a JSON list of burn requests", path.display()))?;
    let mut out = Vec::with_capacity(list.len());
    for (i, b) in list.iter().enumerate() {
        let f = |name: &str| format!("{}: burn {i} {name}", path.display());
        let h32 = |name: &str| -> Result<[u8; 32], String> { unhex_n(json_str(&b[name], &f(name))?, &f(name)) };
        let bound = json_u64(&b["bound"], &f("bound"))?;
        if bound > 1 {
            return Err(f("bound is 0 (a cross-out note) or 1 (a note made by a bound transfer)"));
        }
        let memo = unhex(json_str(&b["memo"], &f("memo"))?).map_err(|e| format!("{}: {e}", f("memo")))?;
        if !memo.is_empty() && memo.len() != POOL_MEMO_BYTES {
            return Err(format!("{}: {} bytes; a memo is empty or {POOL_MEMO_BYTES} bytes", f("memo"), memo.len()));
        }
        out.push(BurnRequest {
            spent_txid: h32("spent_txid")?,
            spent_vout: u32::try_from(json_u64(&b["spent_vout"], &f("spent_vout"))?).map_err(|_| f("spent_vout does not fit 32 bits"))?,
            asset: h32("asset")?,
            cx: h32("cx")?,
            cy: h32("cy")?,
            auth_key: h32("auth_key")?,
            bound: bound as u8,
            total_units: json_u64(&b["total_units"], &f("total_units"))?,
            blinding: h32("blinding")?,
            units_out: json_u64(&b["units_out"], &f("units_out"))?,
            inner: h32("inner")?,
            memo,
            fee_to: unhex_n(json_str(&b["fee_to"], &f("fee_to"))?, &f("fee_to"))?,
        });
    }
    Ok(out)
}

/// Reads a mint stream file back from disk and runs it through the function the mint guests run.
pub fn replay_mint_file(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let items = stream::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    guarded("the guest logic (run_mint) refused the stream", move || {
        let mut r = StreamReader::new(items);
        let pv = run_mint(&mut r);
        r.finish();
        pv
    })
}

/// Writes `mint.stream`, `mint.pv.hex` and `manifest.json` into `out` for `burns`, against the mirror's roots. The
/// stream gets its final name only after it was read back from disk and `run_mint` committed the predicted bytes.
pub fn emit(m: &crate::relay::Mirror, at_height: u64, burns: &[BurnRequest], out: &Path) -> Result<Value, String> {
    std::fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    if out.join("manifest.json").exists() || out.join("mint.stream").exists() {
        return Err(format!("{} already holds a run: give an empty directory", out.display()));
    }
    if burns.is_empty() {
        return Err("no burn requests: the mint guest refuses an empty batch".into());
    }
    let asm = &m.asm;
    let cb = asm.chain_binding;
    let (burn_root, pool_root) = (asm.state.burn_root, asm.state.pool_root);
    let mut w = StreamWriter::new();
    let ws = guarded("a burn request is not one the mirror holds", || asm.assemble_mints(&mut w, burns))?;
    let minted = verify_mints(&cb, &burn_root, &pool_root, &ws).map_err(|e| format!("the mint guest would refuse this batch: {e}"))?;
    let pv = encode_mint_pv(&cb, &burn_root, &pool_root, &minted);
    let size = ziren_input_bytes(&w.items);
    if size > ZIREN_INPUT_REGION_BYTES {
        return Err(format!("the batch takes {size} bytes of the Ziren guest's input region, over its {ZIREN_INPUT_REGION_BYTES}: fewer burns per batch"));
    }
    let bytes = stream::encode(&w.items)?;
    let tmp = out.join("mint.stream.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    let checked = replay_mint_file(&tmp).and_then(|got| {
        if got == pv {
            Ok(())
        } else {
            Err(format!("the guest logic commits {} for the written stream, the prediction was {}", hex(&got), hex(&pv)))
        }
    });
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("the mint stream failed its replay check and was not written: {e}"));
    }
    std::fs::rename(&tmp, out.join("mint.stream")).map_err(|e| format!("rename {}: {e}", tmp.display()))?;
    write_atomic(&out.join("mint.pv.hex"), format!("{}\n", hex(&pv)).as_bytes())?;
    let manifest = json!({
        "tool": "bridge-operator mint",
        "gate_chain_id": asm.gate_chain_id,
        "gate_address": hex0x(&asm.gate_address),
        "chain_binding": hex0x(&cb),
        "state_height": at_height,
        "bitcoinBurnRoot": hex0x(&burn_root),
        "bitcoinPoolRoot": hex0x(&pool_root),
        "stream": "mint.stream",
        "pv": "mint.pv.hex",
        "items": w.items.len(),
        "stream_bytes": bytes.len(),
        "stream_sha256": hex(&sha256(&bytes)),
        "ziren_input_bytes": size,
        "ziren_input_region_bytes": ZIREN_INPUT_REGION_BYTES,
        "public_values_sha256": hex(&sha256(&pv)),
        "mints": minted.iter().zip(burns).map(|(x, b)| json!({
            "bridgeId": hex0x(&x.bridge_id),
            "burnId": hex0x(&x.burn_id),
            "unitsOut": x.units_out,
            "fee": x.fee,
            "inner": hex0x(&x.inner),
            "memoHash": hex0x(&x.memo_hash),
            "feeTo": hex0x(&x.fee_to),
            "memo": hex0x(&b.memo),
        })).collect::<Vec<_>>(),
    });
    write_atomic(&out.join("manifest.json"), format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()).as_bytes())?;
    Ok(manifest)
}
