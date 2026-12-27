//! The batch program: every spend's garnish packet is checked against its eight public words, then the batch is
//! folded into its id with the slow leg's leaf/fold/id digest scheme (`DualMode`'s `publish` / `idFor`).
//!
//! A spend is `{ pub_words, packet }`: the eight public words `[root, asset, nf0, nf1, out0, out1, publicOut,
//! extHash]` of `ShieldedPoolV2._spend`, and the garnish v2 packet (FRI32G23) the wallet made for them on the user's
//! device, the same packet fast mode sends on chain. `garnish::verify` accepts it exactly when the on-chain garnish
//! program would. The batch program sees no note secret, so whoever proves a batch learns nothing a fast-mode
//! transaction would not publish.
//!
//! What a batch id says: for every leaf `keccak256(0x00 || pub_words)` of the batch, in order, a garnish packet for
//! those public words was accepted. The spend relation itself (transact.circom) is what the garnish proves; it is not
//! run here. As before there is no batch-wide check: the pool keeps the nullifier set and the root history, and the
//! same spend may appear twice in a batch (`Settlement.t.sol::testMaxDepthAndReplay` publishes one leaf 256 times).

use crate::garnish::{self, Reject};
use tiny_keccak::{Hasher, Keccak};

/// The profile string batch ids are committed under. `DualMode.sol`'s `PROFILE` must be the keccak256 of the same
/// string for a batch of this program to publish there.
///
/// v1 (`Tacit/PoolV2/FRI72/v1`) was the program that took every spend's witness and ran the spend relation on it;
/// v2 is this program, which takes garnish packets. The id binds the string, so a batch of one program can never
/// carry the id of a batch of the other.
pub const PROFILE: &str = "Tacit/PoolV2/FRI72/v2";

/// keccak256 of `PROFILE`.
pub fn profile() -> [u8; 32] {
    keccak(&[PROFILE.as_bytes()])
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut k = Keccak::v256();
    for p in parts {
        k.update(p);
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// `keccak256(abi.encodePacked(bytes1(0x00), pub))` — the per-spend leaf, exactly as
/// `DualMode._slow` computes it from the eight public words.
pub fn leaf_hash(pub_words: &[[u8; 32]; 8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(&[0u8]);
    for w in pub_words {
        k.update(w);
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// `keccak256(abi.encodePacked(bytes1(0x01), a, b))` — `DualMode._node`.
pub fn node_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    keccak(&[&[1u8], a, b])
}

/// Pairwise bottom-up fold with the odd leaf duplicated against itself — `DualMode.publish`'s
/// loop is this exact fold. `leaves.len()` must be in `1..=256` (the caller's responsibility,
/// matching `DualMode.publish`'s own `n == 0 || n > 256` guard).
pub fn fold(leaves: &[[u8; 32]]) -> [u8; 32] {
    assert!(!leaves.is_empty() && leaves.len() <= 256);
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let w = level.len();
        let mut next = Vec::with_capacity((w + 1) / 2);
        let mut j = 0;
        while j < w {
            let right = if j + 1 < w { level[j + 1] } else { level[j] };
            next.push(node_hash(&level[j], &right));
            j += 2;
        }
        level = next;
    }
    level[0]
}

/// `DualMode.idFor(pool, count, root)` = `keccak256(abi.encode(PROFILE, block.chainid,
/// address(this), pool, count, root))`. `abi.encode` of six value types (no dynamic members) is
/// just six left-padded 32-byte words concatenated, no offset table.
pub fn batch_id(
    profile: &[u8; 32],
    chain_id: u64,
    verifier_addr: &[u8; 20],
    pool_addr: &[u8; 20],
    count: u64,
    root: &[u8; 32],
) -> [u8; 32] {
    let mut chain_word = [0u8; 32];
    chain_word[24..].copy_from_slice(&chain_id.to_be_bytes());
    let mut verifier_word = [0u8; 32];
    verifier_word[12..].copy_from_slice(verifier_addr);
    let mut pool_word = [0u8; 32];
    pool_word[12..].copy_from_slice(pool_addr);
    let mut count_word = [0u8; 32];
    count_word[24..].copy_from_slice(&count.to_be_bytes());
    keccak(&[profile, &chain_word, &verifier_word, &pool_word, &count_word, root])
}

/// The on-chain context a batch's `id` is bound to: the verifier's own address (`DualMode`'s
/// `address(this)` inside `idFor`), the real chain id, and the `pool` the publisher names. Fixed
/// per deployment, supplied by the host — see the `guest` crate.
#[derive(Debug, Clone, Copy)]
pub struct BatchContext {
    pub chain_id: u64,
    pub verifier_addr: [u8; 20],
    pub pool_addr: [u8; 20],
}

/// One spend of a batch: its eight public words (big-endian 32-byte words) and the garnish v2 packet made for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spend<'a> {
    pub pub_words: [[u8; 32]; 8],
    pub packet: &'a [u8],
}

/// The spend at `index` of the batch was refused by the garnish verifier with `reject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendRefused {
    pub index: usize,
    pub reject: Reject,
}

/// What a run of the batch program produces: every spend's public words, the per-spend leaves (what `publish` is
/// called with), the folded root, and the `id` the guest commits as its sole public output.
#[derive(Debug, Clone)]
pub struct BatchResult {
    pub pubs: Vec<[[u8; 32]; 8]>,
    pub leaves: Vec<[u8; 32]>,
    pub root: [u8; 32],
    pub id: [u8; 32],
}

/// Checks every spend's garnish packet against its public words, then folds the spends' leaves and binds them into
/// one `id` — this is the entire guest program's logic (the guest is a thin io wrapper around this one call). The
/// first spend whose packet is refused fails the whole batch. `spends.len()` must be in `1..=256`.
pub fn prove_batch(ctx: &BatchContext, spends: &[Spend]) -> Result<BatchResult, SpendRefused> {
    assert!(!spends.is_empty() && spends.len() <= 256);
    let mut pubs = Vec::with_capacity(spends.len());
    let mut leaves = Vec::with_capacity(spends.len());
    for (index, spend) in spends.iter().enumerate() {
        garnish::verify(&spend.pub_words, spend.packet).map_err(|reject| SpendRefused { index, reject })?;
        leaves.push(leaf_hash(&spend.pub_words));
        pubs.push(spend.pub_words);
    }
    let root = fold(&leaves);
    let id = batch_id(&profile(), ctx.chain_id, &ctx.verifier_addr, &ctx.pool_addr, spends.len() as u64, &root);
    Ok(BatchResult { pubs, leaves, root, id })
}
