//! Bitcoin blocks: where they come from, how a raw block is cut into its transactions, and the checks a block must pass
//! before the assembler sees it (the relay guest's own checks, run here first so a bad block is a message and not a panic).

use crate::rpc::Rpc;
use crate::stream::ziren_bytes_item;
use crate::util::{hex, rev32, write_atomic};
use cxfer_core::bitcoin;
use cxfer_core::gate_mirror::Block;
use serde_json::json;
use std::path::PathBuf;

/// Bitcoin's compact size at `pos`: `(value, bytes used)`.
fn compact(d: &[u8], pos: usize) -> Result<(usize, usize), String> {
    let short = || "cut short inside a length".to_string();
    let first = *d.get(pos).ok_or_else(short)?;
    let (v, l) = match first {
        0xfd => (u16::from_le_bytes(d.get(pos + 1..pos + 3).ok_or_else(short)?.try_into().unwrap()) as u64, 3),
        0xfe => (u32::from_le_bytes(d.get(pos + 1..pos + 5).ok_or_else(short)?.try_into().unwrap()) as u64, 5),
        0xff => (u64::from_le_bytes(d.get(pos + 1..pos + 9).ok_or_else(short)?.try_into().unwrap()), 9),
        b => (b as u64, 1),
    };
    // nothing in a block is longer than the block
    if v > d.len() as u64 {
        return Err(format!("a length of {v} in {} bytes", d.len()));
    }
    Ok((v as usize, l))
}

fn compact_bytes(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => [vec![0xfd], (n as u16).to_le_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![0xfe], (n as u32).to_le_bytes().to_vec()].concat(),
        _ => [vec![0xff], (n as u64).to_le_bytes().to_vec()].concat(),
    }
}

/// The length of the transaction that starts `d` (legacy or SegWit serialization), so a raw block can be cut into its
/// transactions. A mistake here cannot pass unseen: [`check_block`] re-hashes the pieces against the header.
pub fn tx_len(d: &[u8]) -> Result<usize, String> {
    let adv = |p: usize, k: usize| -> Result<usize, String> {
        p.checked_add(k).filter(|e| *e <= d.len()).ok_or_else(|| "transaction cut short".to_string())
    };
    let mut p = adv(0, 4)?;
    let segwit = d.len() >= 6 && d[4] == 0x00 && d[5] == 0x01;
    if segwit {
        p = 6;
    }
    let (n_in, l) = compact(d, p)?;
    p = adv(p, l)?;
    if n_in == 0 {
        return Err("a transaction with no inputs".into());
    }
    for _ in 0..n_in {
        p = adv(p, 36)?;
        let (script, l) = compact(d, p)?;
        p = adv(adv(adv(p, l)?, script)?, 4)?;
    }
    let (n_out, l) = compact(d, p)?;
    p = adv(p, l)?;
    for _ in 0..n_out {
        p = adv(p, 8)?;
        let (script, l) = compact(d, p)?;
        p = adv(adv(p, l)?, script)?;
    }
    if segwit {
        for _ in 0..n_in {
            let (items, l) = compact(d, p)?;
            p = adv(p, l)?;
            for _ in 0..items {
                let (item, l) = compact(d, p)?;
                p = adv(adv(p, l)?, item)?;
            }
        }
    }
    adv(p, 4)
}

/// A raw block (80-byte header, transaction count, transactions) as the assembler's [`Block`].
pub fn parse_block(raw: &[u8]) -> Result<Block, String> {
    if raw.len() < 81 {
        return Err(format!("{} bytes is not a block (a header alone is 80)", raw.len()));
    }
    let (n, l) = compact(raw, 80)?;
    let mut p = 80 + l;
    let mut txs = Vec::with_capacity(n.min(1 << 16));
    for i in 0..n {
        let len = tx_len(&raw[p..]).map_err(|e| format!("transaction {i} of {n}: {e}"))?;
        txs.push(raw[p..p + len].to_vec());
        p += len;
    }
    if p != raw.len() {
        return Err(format!("{} bytes follow the last of the block's {n} transactions", raw.len() - p));
    }
    Ok(Block { header: raw[..80].to_vec(), txs })
}

/// The inverse of [`parse_block`].
pub fn serialize_block(b: &Block) -> Vec<u8> {
    let mut out = b.header.clone();
    out.extend(compact_bytes(b.txs.len()));
    for t in &b.txs {
        out.extend_from_slice(t);
    }
    out
}

/// What [`check_block`] learned about a block.
#[derive(Clone, Debug)]
pub struct Checked {
    /// The block's hash, in the byte order the guest and the gate use (the raw double SHA-256; block explorers print it reversed).
    pub hash: [u8; 32],
    pub prev: [u8; 32],
    pub time: u32,
    /// The number of inputs of each transaction.
    pub inputs: Vec<u32>,
    /// What the block takes in the Ziren guest's input region in any proof that reads it: its header, its transaction
    /// count and every transaction.
    pub plain_bytes: u64,
    pub raw_bytes: u64,
}

/// A hash as block explorers print it.
pub fn shown(h: &[u8; 32]) -> String {
    hex(&rev32(h))
}

/// The checks `cxfer_core::gate_relay::run_relay` makes of every block it reads, plus the link to the block before it
/// (`expected_prev`, when known), each with its own message. A block that passes is one the assembler folds without
/// refusing its bytes.
pub fn check_block(height: u64, b: &Block, expected_prev: Option<&[u8; 32]>) -> Result<Checked, String> {
    if b.header.len() != 80 {
        return Err(format!("block {height}: the header is {} bytes, not 80", b.header.len()));
    }
    let hash = bitcoin::double_sha256(&b.header);
    let prev: [u8; 32] = b.header[4..36].try_into().unwrap();
    if let Some(want) = expected_prev {
        if prev != *want {
            return Err(format!(
                "block {height} does not connect: its header names {} as the block before it, but block {} is {} \
                 (the file is out of order or from another chain, or the chain was reorganized)",
                shown(&prev),
                height - 1,
                shown(want)
            ));
        }
    }
    if bitcoin::verify_header_chain(&[b.header.as_slice()]).is_none() {
        return Err(format!("block {height} ({}): the header fails its own proof of work, or its difficulty field is malformed", shown(&hash)));
    }
    if b.txs.is_empty() {
        return Err(format!("block {height}: no transactions"));
    }
    let mut txids = Vec::with_capacity(b.txs.len());
    let mut inputs = Vec::with_capacity(b.txs.len());
    for (i, t) in b.txs.iter().enumerate() {
        txids.push(bitcoin::compute_txid(t).ok_or_else(|| format!("block {height}: transaction {i} is malformed (the guest refuses it)"))?);
        let n = bitcoin::extract_inputs(t).ok_or_else(|| format!("block {height}: the inputs of transaction {i} do not parse"))?.len();
        inputs.push(u32::try_from(n).map_err(|_| format!("block {height}: transaction {i} has too many inputs"))?);
    }
    if bitcoin::compute_merkle_root_checked(&txids) != Some(bitcoin::extract_merkle_root(&b.header)) {
        return Err(format!(
            "block {height} ({}): the transactions are not the complete block: their merkle root is not the header's \
             (a transaction is missing, added, changed or out of order)",
            shown(&hash)
        ));
    }
    if !bitcoin::is_coinbase(&b.txs[0]) {
        return Err(format!("block {height}: transaction 0 is not a coinbase"));
    }
    if let Some(i) = b.txs.iter().skip(1).position(|t| bitcoin::is_coinbase(t)) {
        return Err(format!("block {height}: transaction {} is a second coinbase", i + 1));
    }
    let refs: Vec<&[u8]> = b.txs.iter().map(|t| t.as_slice()).collect();
    if bitcoin::verify_witness_commitment(&refs) == Some(false) {
        return Err(format!("block {height} ({}): the coinbase's witness commitment does not match the transactions' witnesses", shown(&hash)));
    }
    let plain_bytes = ziren_bytes_item(80) + 4 + b.txs.iter().map(|t| ziren_bytes_item(t.len())).sum::<u64>();
    let raw_bytes = 80 + compact_bytes(b.txs.len()).len() as u64 + b.txs.iter().map(|t| t.len() as u64).sum::<u64>();
    Ok(Checked { hash, prev, time: u32::from_le_bytes(b.header[68..72].try_into().unwrap()), inputs, plain_bytes, raw_bytes })
}

/// Where blocks come from: a directory of raw block files named `<height>.bin`, and optionally a bitcoind JSON-RPC
/// endpoint that fills the directory with the blocks it lacks.
pub struct BlockSource {
    pub dir: Option<PathBuf>,
    pub rpc: Option<Rpc>,
}

impl BlockSource {
    pub fn path(&self, height: u64) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(format!("{height}.bin")))
    }

    fn node(&self, height: u64) -> Result<&Rpc, String> {
        self.rpc.as_ref().ok_or_else(|| match self.path(height) {
            Some(p) => format!("block {height}: no file {} and no bitcoind RPC (--bitcoin-rpc or BITCOIN_RPC_URL) to fetch it from", p.display()),
            None => format!("block {height}: neither --blocks-dir nor a bitcoind RPC (--bitcoin-rpc or BITCOIN_RPC_URL) was given"),
        })
    }

    /// The hash bitcoind holds at `height` on its best chain, as it prints it.
    fn node_hash(&self, height: u64) -> Result<String, String> {
        let h = self.node(height)?.call("getblockhash", json!([height]))?;
        h.as_str().map(str::to_string).ok_or_else(|| format!("block {height}: getblockhash did not answer with a hash"))
    }

    /// The raw block at `height`: from the directory, or fetched (`getblockhash`, `getblock <hash> 0`), checked to be the
    /// block of that hash and kept in the directory.
    pub fn raw(&self, height: u64) -> Result<Vec<u8>, String> {
        if let Some(p) = self.path(height).filter(|p| p.exists()) {
            return std::fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()));
        }
        let want = self.node_hash(height)?;
        let text = self.node(height)?.call("getblock", json!([want, 0]))?;
        let raw = hex::decode(text.as_str().ok_or_else(|| format!("block {height}: getblock did not answer with hex"))?)
            .map_err(|e| format!("block {height}: getblock's answer is not hex ({e})"))?;
        if raw.len() < 80 || shown(&bitcoin::double_sha256(&raw[..80])) != want.to_lowercase() {
            return Err(format!("block {height}: the node answered getblock {want} with another block"));
        }
        parse_block(&raw).map_err(|e| format!("block {height} from the node: {e}"))?;
        if let Some(p) = self.path(height) {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
            }
            write_atomic(&p, &raw)?;
        }
        Ok(raw)
    }

    pub fn block(&self, height: u64) -> Result<Block, String> {
        let raw = self.raw(height)?;
        parse_block(&raw).map_err(|e| match self.path(height) {
            Some(p) => format!("block {height} ({}): {e}", p.display()),
            None => format!("block {height}: {e}"),
        })
    }

    /// The 80-byte header at `height`: the start of the block file, or `getblockheader <hash> false`.
    pub fn header(&self, height: u64) -> Result<Vec<u8>, String> {
        if let Some(p) = self.path(height).filter(|p| p.exists()) {
            let raw = std::fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
            return raw.get(..80).map(<[u8]>::to_vec).ok_or_else(|| format!("{}: shorter than a header", p.display()));
        }
        let want = self.node_hash(height)?;
        let text = self.node(height)?.call("getblockheader", json!([want, false]))?;
        let raw = hex::decode(text.as_str().ok_or_else(|| format!("block {height}: getblockheader did not answer with hex"))?)
            .map_err(|e| format!("block {height}: getblockheader's answer is not hex ({e})"))?;
        if raw.len() != 80 || shown(&bitcoin::double_sha256(&raw)) != want.to_lowercase() {
            return Err(format!("block {height}: the node answered getblockheader {want} with another header"));
        }
        Ok(raw)
    }
}

/// The headers of heights `from..=to`, checked to be a chain (each names the one before it, each has valid proof of work).
pub fn header_run(src: &BlockSource, from: u64, to: u64) -> Result<Vec<Vec<u8>>, String> {
    if to < from {
        return Err(format!("--to-height {to} is below --from-height {from}"));
    }
    let mut headers: Vec<Vec<u8>> = Vec::new();
    for h in from..=to {
        let header = src.header(h)?;
        if let Some(last) = headers.last() {
            let prev = bitcoin::double_sha256(last);
            if header[4..36] != prev {
                return Err(format!(
                    "header {h} does not connect: it names {} as the block before it, but header {} is {}",
                    shown(&header[4..36].try_into().unwrap()),
                    h - 1,
                    shown(&prev)
                ));
            }
        }
        if bitcoin::verify_header_chain(&[header.as_slice()]).is_none() {
            return Err(format!("header {h}: fails its own proof of work, or its difficulty field is malformed"));
        }
        headers.push(header);
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_sizes_round_trip() {
        for n in [0usize, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0x12_3456] {
            let mut d = compact_bytes(n);
            let used = d.len();
            d.resize(used.max(n) + 1, 0); // `compact` refuses a length longer than its buffer
            assert_eq!(compact(&d, 0).unwrap(), (n, used), "{n}");
        }
        assert!(compact(&[0xfd, 1], 0).is_err());
        assert!(compact(&[5], 0).is_err(), "a length longer than the buffer");
    }

    #[test]
    fn a_legacy_and_a_segwit_transaction_are_measured_exactly() {
        // version, 1 input (36 + empty script + sequence), 1 output (8 + 1-byte script), locktime
        let mut legacy = vec![1, 0, 0, 0, 1];
        legacy.extend_from_slice(&[7; 36]);
        legacy.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
        legacy.extend_from_slice(&[0; 8]);
        legacy.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
        assert_eq!(tx_len(&legacy).unwrap(), legacy.len());
        let mut two = legacy.clone();
        two.extend_from_slice(&legacy);
        assert_eq!(tx_len(&two).unwrap(), legacy.len(), "only the first transaction is measured");
        assert!(tx_len(&legacy[..legacy.len() - 1]).is_err());

        let mut segwit = vec![2, 0, 0, 0, 0, 1, 1];
        segwit.extend_from_slice(&[7; 36]);
        segwit.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
        segwit.extend_from_slice(&[0; 8]);
        segwit.extend_from_slice(&[1, 0x51]);
        segwit.extend_from_slice(&[2, 3, 9, 9, 9, 0]); // witness: two items, 3 bytes and empty
        segwit.extend_from_slice(&[0; 4]);
        assert_eq!(tx_len(&segwit).unwrap(), segwit.len());
        assert_eq!(bitcoin::compute_txid(&segwit).map(|_| ()), Some(()), "and the core reads the same bytes as one transaction");
    }
}
