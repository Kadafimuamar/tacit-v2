//! The gate's cross-out log: reading it from an Ethereum node (`log`) and the file `relay` and `mint` take.
//!
//! `BridgeGate.crossOut` (contracts/poolv2/src/BridgeGate.sol) appends one entry per cross-out and emits
//! `CrossOutRecorded(bytes32 indexed claimId, bytes32 destCommitment, bytes32 indexed bridgeId, uint64 units)`. The entry's
//! time is not in the event: it is `block.timestamp` of the block that holds it. The gate keeps a running hash of the
//! entries, `crossOutHashAt[n + 1] = keccak256(CHAIN_BINDING, crossOutHashAt[n], claimId, destCommitment, bridgeId, uint64
//! units, uint64 time)`, which `cxfer_core::gate_scan::crossout_log_hash` computes for a
//! `cxfer_core::gate_scan::CrossOutEntry`. So entries read from events are the gate's own log exactly when their running
//! hash is the gate's `crossOutHashAt(crossOutCount())`, and `log` refuses to write a file unless it is.

use crate::rpc::Rpc;
use crate::util::{hex0x, json_str, json_u64, unhex, unhex_n};
use cxfer_core::gate_scan::{crossout_log_hash, gate_chain_binding, CrossOutEntry};
use cxfer_core::keccak_bytes;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const EVENT: &str = "CrossOutRecorded(bytes32,bytes32,bytes32,uint64)";

/// The log file, loaded and checked.
pub struct LogFile {
    pub entries: Vec<CrossOutEntry>,
    /// Every entry the gate will ever record with a time below this is in `entries`.
    pub complete_through_time: u64,
}

pub fn running_hash(chain_binding: &[u8; 32], entries: &[CrossOutEntry]) -> [u8; 32] {
    entries.iter().fold([0u8; 32], |h, e| crossout_log_hash(chain_binding, &h, e))
}

fn quantity(v: &Value, what: &str) -> Result<u64, String> {
    let s = json_str(v, what)?;
    let t = s.strip_prefix("0x").ok_or_else(|| format!("{what}: {s:?} is not a 0x quantity"))?;
    u64::from_str_radix(t, 16).map_err(|_| format!("{what}: {s:?} is not a quantity below 2^64"))
}

fn word(data: &[u8], i: usize, what: &str) -> Result<[u8; 32], String> {
    data.get(32 * i..32 * i + 32).map(|w| w.try_into().unwrap()).ok_or_else(|| format!("{what}: the answer is {} bytes", data.len()))
}

fn word_u64(w: &[u8; 32], what: &str) -> Result<u64, String> {
    if w[..24] != [0u8; 24] {
        return Err(format!("{what}: {} does not fit 64 bits", hex0x(w)));
    }
    Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

/// One `CrossOutRecorded` log, as `eth_getLogs` returns it, with the timestamp of its block: the entry the relay guest
/// takes. Topics: the event signature, `claimId`, `bridgeId`. Data: `destCommitment`, then `units` as a 32-byte word.
pub fn entry_from_log(log: &Value, time: u64) -> Result<CrossOutEntry, String> {
    let topics = log["topics"].as_array().ok_or("a log has no topics")?;
    if topics.len() != 3 {
        return Err(format!("a CrossOutRecorded log has {} topics, expected 3", topics.len()));
    }
    let topic0: [u8; 32] = unhex_n(json_str(&topics[0], "topic 0")?, "topic 0")?;
    if topic0 != keccak_bytes(EVENT.as_bytes()) {
        return Err("a log's first topic is not CrossOutRecorded".into());
    }
    let data = unhex(json_str(&log["data"], "log data")?)?;
    if data.len() != 64 {
        return Err(format!("a CrossOutRecorded log carries {} data bytes, expected 64", data.len()));
    }
    Ok(CrossOutEntry {
        claim_id: unhex_n(json_str(&topics[1], "topic 1")?, "claimId")?,
        dest_commitment: word(&data, 0, "destCommitment")?,
        bridge_id: unhex_n(json_str(&topics[2], "topic 2")?, "bridgeId")?,
        units: word_u64(&word(&data, 1, "units")?, "units")?,
        time,
    })
}

fn call(rpc: &Rpc, gate: &[u8; 20], block: u64, signature: &str, arg: Option<[u8; 32]>) -> Result<[u8; 32], String> {
    let mut data = keccak_bytes(signature.as_bytes())[..4].to_vec();
    if let Some(a) = arg {
        data.extend_from_slice(&a);
    }
    let out = rpc.call("eth_call", json!([{ "to": hex0x(gate), "data": hex0x(&data) }, format!("0x{block:x}")]))?;
    word(&unhex(json_str(&out, signature)?)?, 0, signature)
}

/// Reads the gate's whole log from `from_block` (the gate's deployment block, or any block before its first cross-out)
/// through `to_block` (`finalized`, `safe`, `latest` or a number) and returns the log file's JSON. Refuses unless the
/// node is on `chain_id` and the entries' running hash is the gate's own at `to_block`.
pub fn read_from_chain(rpc: &Rpc, chain_id: u64, gate: &[u8; 20], from_block: u64, to_block: &str, chunk: u64) -> Result<Value, String> {
    let node_chain = quantity(&rpc.call("eth_chainId", json!([]))?, "eth_chainId")?;
    if node_chain != chain_id {
        return Err(format!("the node is on chain {node_chain}, not --gate-chain-id {chain_id}"));
    }
    let tag = match to_block.parse::<u64>() {
        Ok(n) => format!("0x{n:x}"),
        Err(_) => to_block.to_string(),
    };
    let head = rpc.call("eth_getBlockByNumber", json!([tag, false]))?;
    if head.is_null() {
        return Err(format!("the node has no block {to_block:?}"));
    }
    let to = quantity(&head["number"], "block number")?;
    let through = quantity(&head["timestamp"], "block timestamp")?;
    if from_block > to {
        return Err(format!("--from-block {from_block} is above the block read to ({to})"));
    }
    let code = rpc.call("eth_getCode", json!([hex0x(gate), format!("0x{to:x}")]))?;
    if unhex(json_str(&code, "eth_getCode")?)?.is_empty() {
        return Err(format!("there is no contract at the gate address at block {to}"));
    }

    let topic0 = hex0x(&keccak_bytes(EVENT.as_bytes()));
    let mut logs: Vec<(u64, u64, Value)> = Vec::new();
    let mut start = from_block;
    while start <= to {
        let end = to.min(start.saturating_add(chunk.max(1) - 1));
        let got = rpc.call(
            "eth_getLogs",
            json!([{ "address": hex0x(gate), "topics": [topic0], "fromBlock": format!("0x{start:x}"), "toBlock": format!("0x{end:x}") }]),
        )?;
        for l in got.as_array().ok_or("eth_getLogs did not answer with a list")? {
            if l["removed"].as_bool() == Some(true) {
                return Err("the node returned a removed log: read again from a block that is final".into());
            }
            logs.push((quantity(&l["blockNumber"], "log blockNumber")?, quantity(&l["logIndex"], "logIndex")?, l.clone()));
        }
        start = end + 1;
    }
    logs.sort_by_key(|(b, i, _)| (*b, *i));

    // the time of an entry is its block's timestamp
    let mut blocks: BTreeMap<u64, (String, u64)> = BTreeMap::new();
    let mut entries = Vec::with_capacity(logs.len());
    let mut rows = Vec::with_capacity(logs.len());
    for (n, (number, index, l)) in logs.iter().enumerate() {
        if !blocks.contains_key(number) {
            let b = rpc.call("eth_getBlockByNumber", json!([format!("0x{number:x}"), false]))?;
            blocks.insert(*number, (json_str(&b["hash"], "block hash")?.to_lowercase(), quantity(&b["timestamp"], "block timestamp")?));
        }
        let (hash, time) = &blocks[number];
        if json_str(&l["blockHash"], "log blockHash")?.to_lowercase() != *hash {
            return Err(format!("the log at block {number} index {index} is from another block of that number: read again from a block that is final"));
        }
        let e = entry_from_log(l, *time)?;
        if entries.last().is_some_and(|p: &CrossOutEntry| p.time > e.time) {
            return Err(format!("entry {n} is earlier than the entry before it"));
        }
        rows.push(json!({
            "index": n,
            "claim_id": hex0x(&e.claim_id),
            "dest_commitment": hex0x(&e.dest_commitment),
            "bridge_id": hex0x(&e.bridge_id),
            "units": e.units.to_string(),
            "time": e.time.to_string(),
            "block_number": number,
            "log_index": index,
            "tx_hash": l["transactionHash"],
        }));
        entries.push(e);
    }

    // the gate's own count and running hash at the block read to
    let count = word_u64(&call(rpc, gate, to, "crossOutCount()", None)?, "crossOutCount()")?;
    if count != entries.len() as u64 {
        return Err(format!(
            "the gate holds {count} cross-outs at block {to} but {} CrossOutRecorded events were found from block {from_block}: \
             --from-block is after the first cross-out, or the node's logs are incomplete",
            entries.len()
        ));
    }
    let mut n_word = [0u8; 32];
    n_word[24..].copy_from_slice(&count.to_be_bytes());
    let gate_hash = call(rpc, gate, to, "crossOutHashAt(uint256)", Some(n_word))?;
    let chain_binding = gate_chain_binding(chain_id, gate);
    let ours = running_hash(&chain_binding, &entries);
    if gate_hash != ours {
        return Err(format!(
            "the entries read do not hash to the gate's crossOutHashAt({count}): the gate holds {}, the entries give {}",
            hex0x(&gate_hash),
            hex0x(&ours)
        ));
    }
    Ok(json!({
        "gate_chain_id": chain_id,
        "gate_address": hex0x(gate),
        "chain_binding": hex0x(&chain_binding),
        "from_block": from_block,
        "to_block": to,
        "to_block_hash": head["hash"],
        "complete_through_time": through,
        "cross_out_count": count,
        "cross_out_hash": hex0x(&gate_hash),
        "gate_at_to_block": {
            "attestedCrossOutCount": word_u64(&call(rpc, gate, to, "attestedCrossOutCount()", None)?, "attestedCrossOutCount()")?,
            "knownReflectionDigest": hex0x(&call(rpc, gate, to, "knownReflectionDigest()", None)?),
            "lastReflectionBlockHash": hex0x(&call(rpc, gate, to, "lastReflectionBlockHash()", None)?),
        },
        "entries": rows,
    }))
}

/// Loads a log file for the gate `(chain_id, gate)`. Refused: a file for another gate, entries whose times decrease, and
/// entries that do not hash to the file's own `cross_out_hash`.
pub fn load(path: &Path, chain_id: u64, gate: &[u8; 20]) -> Result<LogFile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not JSON ({e})", path.display()))?;
    let at = |what: &str| format!("{}: {what}", path.display());
    if json_u64(&v["gate_chain_id"], &at("gate_chain_id"))? != chain_id {
        return Err(at("the log is of another chain than --gate-chain-id"));
    }
    if unhex_n::<20>(json_str(&v["gate_address"], &at("gate_address"))?, &at("gate_address"))? != *gate {
        return Err(at("the log is of another gate than --gate-address"));
    }
    let mut entries = Vec::new();
    for (i, e) in v["entries"].as_array().ok_or_else(|| at("no entries list"))?.iter().enumerate() {
        let f = |name: &str| at(&format!("entry {i} {name}"));
        let entry = CrossOutEntry {
            claim_id: unhex_n(json_str(&e["claim_id"], &f("claim_id"))?, &f("claim_id"))?,
            dest_commitment: unhex_n(json_str(&e["dest_commitment"], &f("dest_commitment"))?, &f("dest_commitment"))?,
            bridge_id: unhex_n(json_str(&e["bridge_id"], &f("bridge_id"))?, &f("bridge_id"))?,
            units: json_u64(&e["units"], &f("units"))?,
            time: json_u64(&e["time"], &f("time"))?,
        };
        if entries.last().is_some_and(|p: &CrossOutEntry| p.time > entry.time) {
            return Err(f("time is earlier than the entry before it"));
        }
        entries.push(entry);
    }
    if json_u64(&v["cross_out_count"], &at("cross_out_count"))? != entries.len() as u64 {
        return Err(at("cross_out_count is not the number of entries"));
    }
    let want: [u8; 32] = unhex_n(json_str(&v["cross_out_hash"], &at("cross_out_hash"))?, &at("cross_out_hash"))?;
    if running_hash(&gate_chain_binding(chain_id, gate), &entries) != want {
        return Err(at("the entries do not hash to cross_out_hash (the file was changed, or is of another gate)"));
    }
    Ok(LogFile { entries, complete_through_time: json_u64(&v["complete_through_time"], &at("complete_through_time"))? })
}
