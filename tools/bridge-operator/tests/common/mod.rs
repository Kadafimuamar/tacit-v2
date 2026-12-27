//! Test helpers. The transaction and block builders are copied from the tests of
//! contracts/sp1/pool-s/cxfer-core/src/gate_mirror.rs (`varint`, `tx_keyed`, `p2tr`, `coinbase`, `block_at`, `mint_env`,
//! `burn_body`, `sign_burn`), which that pinned crate keeps private; the signer is k256's BIP-340 one.
#![allow(dead_code)]

use bridge_operator::blocks::serialize_block;
use cxfer_core::bitcoin::{self, compute_merkle_root_checked, double_sha256};
use cxfer_core::gate_mirror::Block;
use cxfer_core::gate_scan::ADMIT_MARGIN;
use k256::schnorr::SigningKey;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub const GATE: [u8; 20] = [0x5e; 20];
pub const CHAIN: u64 = 1;
/// The admission time of the test blocks (their headers are stamped `ADMIT_MARGIN` later), and an entry older than it.
pub const T0: u32 = 1_700_000_000;
pub const EARLIER: u64 = T0 as u64 - 3600;
pub const ASSET: [u8; 32] = [0x11; 32];
pub const AUTH_SEED: [u8; 32] = [0x44; 32];
pub const UNITS: u64 = 1000;
/// The height of the genesis anchor in the synthetic chains.
pub const GENESIS: u64 = 100;
pub const ANCHOR: [u8; 32] = [0xaa; 32];

/// The x-only public key of `seed`: the key a note is homed at when `seed` may burn it.
pub fn xonly(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).expect("a valid secret").verifying_key().to_bytes().into()
}

/// A BIP-340 signature by `seed` over the 32-byte message `msg`.
pub fn bip340_sign(seed: &[u8; 32], msg: &[u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(seed).expect("a valid secret").sign_raw(msg, &[0x07; 32]).expect("sign").to_bytes()
}

pub fn varint(n: usize) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    }
}

/// A segwit tx spending `inputs` (no scriptSig), paying `outputs`, whose first input carries a Taproot script-path
/// witness holding `payload` as a TACIT envelope (or a plain 1-item witness when there is none).
pub fn tx(inputs: &[([u8; 32], u32)], outputs: &[(u64, Vec<u8>)], payload: Option<&[u8]>) -> Vec<u8> {
    let mut t = vec![0x02, 0, 0, 0, 0x00, 0x01];
    t.extend(varint(inputs.len()));
    for (txid, vout) in inputs {
        t.extend_from_slice(txid);
        t.extend_from_slice(&vout.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&[0xfd, 0xff, 0xff, 0xff]);
    }
    t.extend(varint(outputs.len()));
    for (v, spk) in outputs {
        t.extend_from_slice(&v.to_le_bytes());
        t.extend(varint(spk.len()));
        t.extend_from_slice(spk);
    }
    for i in 0..inputs.len() {
        match (i, payload) {
            (0, Some(p)) => {
                let mut script = vec![0x20];
                script.extend_from_slice(&[0u8; 32]);
                script.extend_from_slice(&[0xac, 0x00, 0x63, 0x05]);
                script.extend_from_slice(b"TACIT");
                script.extend_from_slice(&[0x01, 0x01, 0x4d, (p.len() & 0xff) as u8, (p.len() >> 8) as u8]);
                script.extend_from_slice(p);
                script.push(0x68);
                t.push(0x03);
                t.push(0x40);
                t.extend_from_slice(&[0u8; 0x40]);
                t.extend(varint(script.len()));
                t.extend_from_slice(&script);
                t.push(0x21);
                t.extend_from_slice(&[0xc0; 0x21]);
            }
            _ => {
                t.push(0x01);
                t.push(0x40);
                t.extend_from_slice(&[0u8; 0x40]);
            }
        }
    }
    t.extend_from_slice(&[0u8; 4]);
    t
}

pub fn p2tr(key: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(key);
    s
}

/// A SegWit coinbase committing the BIP141 witness root of `others` (the non-coinbase txs, in order).
pub fn coinbase(height: u8, others: &[Vec<u8>]) -> Vec<u8> {
    let mut wtxids = vec![[0u8; 32]];
    wtxids.extend(others.iter().map(|t| double_sha256(t)));
    let root = compute_merkle_root_checked(&wtxids).expect("witness root");
    let mut pre = [0u8; 64];
    pre[..32].copy_from_slice(&root);
    let commitment = double_sha256(&pre); // reserved value = 32 zero bytes
    let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    spk.extend_from_slice(&commitment);
    let mut t = vec![0x01, 0, 0, 0, 0x00, 0x01, 0x01];
    t.extend_from_slice(&[0u8; 32]);
    t.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    t.extend_from_slice(&[0x02, 0x01, height]); // scriptSig: a 1-byte push of the height
    t.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    t.push(0x02);
    t.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    t.extend_from_slice(&[0x01, 0x51]);
    t.extend_from_slice(&0u64.to_le_bytes());
    t.extend(varint(spk.len()));
    t.extend_from_slice(&spk);
    t.extend_from_slice(&[0x01, 0x20]); // witness: one item, the 32-byte reserved value
    t.extend_from_slice(&[0u8; 32]);
    t.extend_from_slice(&[0u8; 4]);
    t
}

/// Mines a block at the test difficulty over `others`, linking to `prev` (a hash). `time` is in admission terms: the
/// header is stamped `ADMIT_MARGIN` later.
pub fn block_at(prev: [u8; 32], height: u8, time: u32, others: Vec<Vec<u8>>) -> (Block, [u8; 32]) {
    let mut txs = vec![coinbase(height, &others)];
    txs.extend(others);
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| bitcoin::compute_txid(t).unwrap()).collect();
    let merkle = compute_merkle_root_checked(&txids).unwrap();
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&(time + ADMIT_MARGIN as u32).to_le_bytes());
    h[72..76].copy_from_slice(&0x1f7fffffu32.to_le_bytes());
    for nonce in 0u32..5_000_000 {
        h[76..80].copy_from_slice(&nonce.to_le_bytes());
        if bitcoin::verify_header_chain(&[&h[..]]).is_some() {
            return (Block { header: h.to_vec(), txs }, double_sha256(&h));
        }
    }
    panic!("no PoW nonce");
}

/// The payload of a 0x6F cross-out mint.
pub fn mint_env(asset: &[u8; 32], claim: &[u8; 32], cx: &[u8; 32], cy: &[u8; 32], units: u64) -> Vec<u8> {
    let mut e = vec![0x6F];
    e.extend_from_slice(asset);
    e.extend_from_slice(claim);
    e.extend_from_slice(cx);
    e.extend_from_slice(cy);
    e.extend_from_slice(&[0u8; 32]);
    e.extend_from_slice(&units.to_be_bytes());
    e
}

/// A 225-byte 0x2B burn envelope of outpoint `(txid, vout)`: the 161-byte body, then the owner's signature.
pub fn burn_env(asset: &[u8; 32], nu: &[u8; 32], dest: &[u8; 32], target: &[u8; 32], txid: &[u8; 32], vout: u32, seed: &[u8; 32]) -> Vec<u8> {
    let mut e = vec![0x2B];
    e.extend_from_slice(asset);
    e.extend_from_slice(&[0x99; 32]); // bitcoinPoolRoot field (not consumed by the fold)
    e.extend_from_slice(nu);
    e.extend_from_slice(dest);
    e.extend_from_slice(target);
    let msg = cxfer_core::burn_auth_message(target, &e, txid, vout);
    e.extend_from_slice(&bip340_sign(seed, &msg));
    e
}

/// A chain of synthetic blocks above the anchor, written as `<height>.bin` files.
pub struct Chain {
    pub dir: PathBuf,
    pub tip: [u8; 32],
    pub height: u64,
    pub blocks: Vec<Block>,
}

static DIRS: AtomicU32 = AtomicU32::new(0);

/// A new empty directory for one test.
pub fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bridge-operator-test-{}-{name}-{}", std::process::id(), DIRS.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

impl Chain {
    pub fn new(name: &str) -> Chain {
        Chain { dir: scratch(name), tip: ANCHOR, height: GENESIS, blocks: Vec::new() }
    }
    /// Appends a block holding `others` at admission time `time`. Returns its height.
    pub fn push(&mut self, time: u32, others: Vec<Vec<u8>>) -> u64 {
        self.height += 1;
        let (b, hash) = block_at(self.tip, self.height as u8, time, others);
        std::fs::write(self.file(self.height), serialize_block(&b)).unwrap();
        self.blocks.push(b);
        self.tip = hash;
        self.height
    }
    pub fn file(&self, height: u64) -> PathBuf {
        self.dir.join(format!("{height}.bin"))
    }
}

/// A one-thread HTTP server answering JSON-RPC POSTs with `answer(method, params)` (a `result` value, or an `Err` text
/// that becomes a JSON-RPC error). Returns its URL. It lives until the test process ends.
pub fn rpc_server(answer: impl Fn(&str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://user:secret@{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let body = loop {
                let n = conn.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                assert!(head.contains("authorization: basic "), "the password travels as a header");
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break Some(buf[end + 4..end + 4 + len].to_vec());
                }
            };
            let Some(body) = body else { continue };
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let out = match answer(req["method"].as_str().unwrap(), &req["params"]) {
                Ok(result) => serde_json::json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }),
                Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": req["id"], "error": { "code": -1, "message": e } }),
            }
            .to_string();
            let _ = write!(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
        }
    });
    url
}

pub fn read_json(p: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))).unwrap()
}
