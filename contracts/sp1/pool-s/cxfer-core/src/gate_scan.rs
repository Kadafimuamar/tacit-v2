//! Pool S: the Bitcoin-side reflection state for `BridgeGate` (contracts/poolv2/src/BridgeGate.sol).
//!
//! `GateScan` is the minimal state the gate's relay guest folds Bitcoin blocks into. It exists INSTEAD of
//! `ScanReflection`, which carries v1 lanes the gate never uses (cBTC locks, AMM reserves, farms, the consumed-nu
//! fast lane, honored messages, burn-deposit pending set) and commits all of them in its digest. Every fold here
//! is the v1 fold with the v1 fields removed; `tests::gate_scan_folds_match_scan_reflection` runs the same
//! witnesses through both states and requires identical roots, which is what keeps the copies honest.
//!
//! What the gate's Bitcoin lane does, and so all this state has to hold:
//!   * a cross-out mint (opcode 0x6F) creates a note from an Ethereum cross-out the gate recorded (`fold_crossout`);
//!   * a bound transfer (0x39) moves such a note between Bitcoin holders (`fold_cxfer_bound`);
//!   * a reflected burn (0x2B) is the way back: it records burnId -> destCommitment (`fold_burn`), which the gate's
//!     mint proves membership of;
//!   * every other spend of a tracked note is retired through the spent set (`fold_spent`); nothing else onboards.
//!
//! The Ethereum side is the gate's own append-only cross-out log. `ingest_crossout` takes its entries (untrusted input),
//! extending the running hash the gate keeps for the same entries and inserting each into a key -> time set; the gate
//! compares the committed (count, hash) with its own. `fold_crossout` admits a `0x6F` in a block iff its entry's time is
//! not later than that block's median time past less [`ADMIT_MARGIN`] (`advance_block_time`).

use crate::eth_reflection::{eth_crossout_leaf, EthCrossOut, DEST_CHAIN_BITCOIN};
use crate::gate_live::LiveTree;
use crate::{
    btc_note_leaf, commitment_hash, commitment_hash_compressed, imt_empty_root, imt_insert_transition,
    imt_membership, keccak_bytes, keccak_merkle_root, keccak_tree_append_transition, kn, outpoint_key,
    pedersen_commit_xy, reflected_note_leaf_bound, utxo_insert_transition, utxo_membership, verify_cxfer_conservation,
    DetectedSpend, Point, UtxoAccumulator,
};

/// keccak256(abi.encodePacked(uint256 chainId, address gate)): the gate's `CHAIN_BINDING`. The relay guest derives
/// it from the witnessed deployment instead of reading it, so the binding it commits is, by preimage resistance,
/// the real (chain, gate) the on-chain check compares against, and the eth proof's gate address can be tied to it.
pub fn gate_chain_binding(chain_id: u64, gate: &[u8; 20]) -> [u8; 32] {
    let mut b = [0u8; 52];
    b[24..32].copy_from_slice(&chain_id.to_be_bytes());
    b[32..].copy_from_slice(gate);
    keccak_bytes(&b)
}

/// One entry of the gate's cross-out log, as `BridgeGate.crossOut` recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossOutEntry {
    pub claim_id: [u8; 32],
    pub dest_commitment: [u8; 32],
    pub bridge_id: [u8; 32],
    pub units: u64,
    /// `block.timestamp` of the Ethereum block that recorded it.
    pub time: u64,
}

impl CrossOutEntry {
    /// The entry's key in the cross-out set: what a `0x6F` re-derives from its own envelope and output.
    pub fn key(&self) -> [u8; 32] {
        eth_crossout_leaf(&EthCrossOut {
            claim_id: self.claim_id,
            dest_chain: DEST_CHAIN_BITCOIN,
            dest_commitment: self.dest_commitment,
            asset_id: self.bridge_id,
            units: self.units,
        })
    }
}

/// `BridgeGate.crossOutHashAt[n + 1]` from `crossOutHashAt[n]` and entry `n`:
/// `keccak256(abi.encodePacked(CHAIN_BINDING, prev, claimId, destCommitment, bridgeId, uint64 units, uint64 time))`.
pub fn crossout_log_hash(chain_binding: &[u8; 32], prev: &[u8; 32], e: &CrossOutEntry) -> [u8; 32] {
    kn(&[chain_binding, prev, &e.claim_id, &e.dest_commitment, &e.bridge_id, &e.units.to_be_bytes(), &e.time.to_be_bytes()])
}

/// A time as the 32-byte value the cross-out set stores.
pub fn time_word(t: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&t.to_be_bytes());
    w
}

fn word_time(w: &[u8; 32]) -> u64 {
    u64::from_be_bytes(w[24..].try_into().unwrap())
}

/// Blocks in Bitcoin's median-time-past window.
pub const MTP_WINDOW: usize = 11;

/// Seconds a block's admission cutoff sits below its median time past: Bitcoin's limit on how far ahead of real time a
/// header may be stamped. With it, a block's cutoff is never later than the time the block was mined, so every entry a
/// block can admit already existed when the block was made and the block's effect does not change afterwards.
pub const ADMIT_MARGIN: u64 = 2 * 60 * 60;

/// Insert witness for a key -> value set (the burn set and the cross-out set share the shape).
#[derive(Clone, Debug)]
pub struct KvInsert {
    pub low_key: [u8; 32],
    pub low_next: [u8; 32],
    pub low_value: [u8; 32],
    pub low_index: u64,
    pub low_path: Vec<[u8; 32]>,
    pub new_path: Vec<[u8; 32]>,
}

/// A presence claim about a key in the cross-out set. Member: `(low_key == key, next, value)` is the key's own leaf.
/// Non-member: `(low_key, next, value)` is the leaf that straddles it.
#[derive(Clone, Debug)]
pub struct KvPresence {
    pub is_member: bool,
    pub low_key: [u8; 32],
    pub next: [u8; 32],
    pub value: [u8; 32],
    pub index: u64,
    pub path: Vec<[u8; 32]>,
}

/// `Some(Some(value))` for a proven member, `Some(None)` for a proven non-member, `None` for a claim that does not verify.
pub fn kv_presence(root: &[u8; 32], key: &[u8; 32], w: &KvPresence) -> Option<Option<[u8; 32]>> {
    let zero = [0u8; 32];
    if *key == zero || !utxo_membership(root, &w.low_key, &w.next, &w.value, w.index, &w.path) {
        return None;
    }
    if w.is_member {
        return (w.low_key == *key).then_some(Some(w.value));
    }
    // big-endian byte order is numeric order
    (w.low_key < *key && (w.next == zero || *key < w.next)).then_some(None)
}

/// Where a proof stopped inside a Bitcoin block: before input `vin` of transaction `tx` (with `vin` equal to the input count,
/// after its last input and before its envelope), having detected `n_spends` spends of live notes in that transaction so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub block_hash: [u8; 32],
    /// The block's transaction count, which fixes the shape of its transaction tree for every later proof of the block.
    pub n_tx: u32,
    pub tx: u32,
    pub vin: u32,
    pub n_spends: u32,
    /// [`spend_chain`] over those spends, in input order.
    pub spends_hash: [u8; 32],
}

/// One step of the running hash over a transaction's detected spends.
pub fn spend_chain(prev: &[u8; 32], s: &DetectedSpend) -> [u8; 32] {
    kn(&[
        prev, &s.nu, &s.prev_txid, &s.prev_vout.to_be_bytes(), &(s.vin_index as u32).to_be_bytes(), &s.cx, &s.cy, &s.asset,
        &s.auth_key, &[s.bound],
    ])
}

/// The Bitcoin-side reflection state. See the module docs for why this is not `ScanReflection`.
#[derive(Clone)]
pub struct GateScan {
    /// Note tree (headless: root + count, O(delta) per cycle).
    pub pool_root: [u8; 32],
    pub note_count: u64,
    /// Spent-set IMT (every nullifier of every retired tracked note), {0->0} sentinel at index 0.
    pub spent_root: [u8; 32],
    pub spent_count: u64,
    /// The live UTXO set (the vin-lookup source). Committed by root and size; a proof opens the paths it touches.
    pub live: LiveTree,
    /// Bridge-burn set (burnId -> destCommitment): what the gate's mint proves membership of.
    pub burn_root: [u8; 32],
    pub burn_count: u64,
    /// Last reflected Bitcoin height.
    pub height: u64,
    /// The log entries taken in so far, as a key -> time set ({0->0} sentinel at index 0, count starts at 1).
    pub crossout_set_root: [u8; 32],
    pub crossout_set_count: u64,
    /// How many log entries have been taken in, and the gate's running hash at that length ([0;32] at zero).
    pub crossout_count: u64,
    pub crossout_hash: [u8; 32],
    /// Header times of the last MTP_WINDOW reflected blocks, oldest first (zero before there have been that many).
    pub block_times: [u32; MTP_WINDOW],
    /// The highest median time past of any reflected block, less ADMIT_MARGIN. Never decreases.
    pub cutoff: u64,
    /// Cross-out replay gate: IMT of every claimId already minted on Bitcoin ({0->0} sentinel, count starts at 1).
    pub consumed_crossout_root: [u8; 32],
    pub consumed_crossout_count: u64,
    /// Set while a Bitcoin block is partly folded. `height`, `block_times` and `cutoff` already include that block.
    pub cursor: Option<Cursor>,
}

impl Default for GateScan {
    fn default() -> Self {
        Self::genesis()
    }
}

impl GateScan {
    /// Genesis: empty note tree, sentinel-seeded spent / burn / replay sets, empty live set. The handed live set
    /// at deploy MUST be empty: a seeded one is pinned only by the digest chain and could carry any asset.
    pub fn genesis() -> Self {
        Self {
            pool_root: keccak_merkle_root(&[]),
            note_count: 0,
            spent_root: imt_empty_root(),
            spent_count: 1,
            live: LiveTree::new(),
            burn_root: UtxoAccumulator::new().root(),
            burn_count: 1,
            height: 0,
            crossout_set_root: UtxoAccumulator::new().root(),
            crossout_set_count: 1,
            crossout_count: 0,
            crossout_hash: [0u8; 32],
            block_times: [0u32; MTP_WINDOW],
            cutoff: 0,
            consumed_crossout_root: imt_empty_root(),
            consumed_crossout_count: 1,
            cursor: None,
        }
    }

    /// Genesis at a chosen Bitcoin height: the deployment's resume state. The relay's first batch must start at
    /// `height + 1` (strict append-only), and the gate is deployed with `digest()` of this and the matching block hash.
    pub fn genesis_at(height: u64) -> Self {
        Self { height, ..Self::genesis() }
    }

    /// Cross-out mints folded into the pool so far (the replay set holds a sentinel at index 0).
    pub fn crossouts_folded(&self) -> u64 {
        self.consumed_crossout_count - 1
    }

    /// Resumption anchor: every root + count, the LIVE-set root and size, the height, the log position and the block times.
    /// A resumed cycle proves it continues THIS digest, so the handed live set is pinned and no guard can be skipped.
    pub fn digest(&mut self) -> [u8; 32] {
        let u64b = time_word;
        let live_root = self.live.root();
        let c = self.cursor.unwrap_or(Cursor { block_hash: [0; 32], n_tx: 0, tx: 0, vin: 0, n_spends: 0, spends_hash: [0; 32] });
        let mut times = [0u8; 4 * MTP_WINDOW];
        for (i, t) in self.block_times.iter().enumerate() {
            times[4 * i..4 * i + 4].copy_from_slice(&t.to_be_bytes());
        }
        kn(&[
            b"tacit-gate-scan-v4".as_slice(),
            &self.pool_root, &u64b(self.note_count),
            &self.spent_root, &u64b(self.spent_count),
            &live_root, &u64b(self.live.len()),
            &self.burn_root, &u64b(self.burn_count),
            &u64b(self.height),
            &self.crossout_set_root, &u64b(self.crossout_set_count),
            &u64b(self.crossout_count), &self.crossout_hash,
            &times, &u64b(self.cutoff),
            &self.consumed_crossout_root, &u64b(self.consumed_crossout_count),
            &c.block_hash, &u64b((c.n_tx as u64) << 32 | c.tx as u64), &u64b(c.vin as u64), &u64b(c.n_spends as u64), &c.spends_hash,
        ])
    }

    /// Takes in the next entry of the gate's cross-out log: extends the running hash and inserts the entry's key with its
    /// time. An entry whose key is already present (the witness then proves that leaf) keeps the earlier time.
    pub fn ingest_crossout(&mut self, chain_binding: &[u8; 32], e: &CrossOutEntry, w: &KvInsert) -> Result<(), &'static str> {
        let key = e.key();
        if w.low_key == key {
            if !utxo_membership(&self.crossout_set_root, &key, &w.low_next, &w.low_value, w.low_index, &w.low_path) {
                return Err("cross-out set: claimed-duplicate entry is not a member");
            }
        } else {
            self.crossout_set_root = utxo_insert_transition(
                &self.crossout_set_root, &key, &time_word(e.time), &w.low_key, &w.low_next, &w.low_value, w.low_index,
                &w.low_path, self.crossout_set_count, &w.new_path,
            )
            .ok_or("cross-out set insert witness invalid")?;
            self.crossout_set_count += 1;
        }
        self.crossout_hash = crossout_log_hash(chain_binding, &self.crossout_hash, e);
        self.crossout_count += 1;
        Ok(())
    }

    /// Moves the median-time-past window over the next block's header and returns the cutoff that block's `0x6F`
    /// transactions are admitted against.
    pub fn advance_block_time(&mut self, header: &[u8]) -> u64 {
        self.block_times.rotate_left(1);
        self.block_times[MTP_WINDOW - 1] = u32::from_le_bytes(header[68..72].try_into().expect("header time field"));
        let mut sorted = self.block_times;
        sorted.sort_unstable();
        self.cutoff = self.cutoff.max((sorted[MTP_WINDOW / 2] as u64).saturating_sub(ADMIT_MARGIN));
        self.cutoff
    }

    /// Fold a detected spend's nullifier into the spent set (witnessed IMT insert). The live-set removal and the
    /// nu<->note binding already happened in `scan_tx_spends`; this is the monotone spent-set transition only.
    pub fn fold_spent(
        &mut self,
        nu: &[u8; 32],
        s_low_value: &[u8; 32],
        s_low_next: &[u8; 32],
        s_low_index: u64,
        s_low_path: &[[u8; 32]],
        s_new_path: &[[u8; 32]],
    ) -> Result<(), &'static str> {
        self.spent_root = imt_insert_transition(
            &self.spent_root, nu, s_low_value, s_low_next, s_low_index, s_low_path, self.spent_count, s_new_path,
        )
        .ok_or("spent-set insert witness invalid")?;
        self.spent_count += 1;
        Ok(())
    }

    /// Record a reflected bridge-out: burnId -> destCommitment in the burn set (witnessed insert).
    #[allow(clippy::too_many_arguments)]
    pub fn fold_burn(
        &mut self,
        burn_id: &[u8; 32],
        dest_commitment: &[u8; 32],
        b_low_key: &[u8; 32],
        b_low_next: &[u8; 32],
        b_low_value: &[u8; 32],
        b_low_index: u64,
        b_low_path: &[[u8; 32]],
        b_new_path: &[[u8; 32]],
    ) -> Result<(), &'static str> {
        self.burn_root = utxo_insert_transition(
            &self.burn_root, burn_id, dest_commitment, b_low_key, b_low_next, b_low_value, b_low_index, b_low_path,
            self.burn_count, b_new_path,
        )
        .ok_or("burn-set insert witness invalid")?;
        self.burn_count += 1;
        Ok(())
    }

    /// Append a note to the tree and mark its outpoint live, tagged `bound` (1 = bound-domain leaf, 0 = the
    /// cross-out's unbound leaf).
    #[allow(clippy::too_many_arguments)]
    fn fold_output(
        &mut self,
        note_leaf: &[u8; 32],
        note_path: &[[u8; 32]],
        outpoint: &[u8; 32],
        commitment_hash: &[u8; 32],
        asset: &[u8; 32],
        auth_key: &[u8; 32],
        bound: u8,
    ) -> Result<(), &'static str> {
        self.pool_root = keccak_tree_append_transition(&self.pool_root, self.note_count, note_path, note_leaf)
            .ok_or("note append witness invalid")?;
        self.note_count += 1;
        self.live.insert(outpoint, (*commitment_hash, *asset, *auth_key, bound));
        Ok(())
    }

    /// Fold a confirmed generation-bound CXFER (0x39): its outputs are new BOUND notes, but ONLY if the tx conserves
    /// value (BIP-340 kernel + BP+ range over the spent notes and the envelope's outputs) and every spent note is of
    /// the envelope's asset. Fails closed (folds nothing) otherwise; the caller has already nullified the spends.
    #[allow(clippy::too_many_arguments)]
    pub fn fold_cxfer_bound(
        &mut self,
        asset: &[u8; 32],
        target_chain_binding: &[u8; 32],
        input_outpoints: &[([u8; 32], u32)],
        input_commitments: &[Point],
        input_assets: &[[u8; 32]],
        txid: &[u8; 32],
        output_commitments_compressed: &[[u8; 33]],
        output_paths: &[Vec<[u8; 32]>],
        output_vouts: &[u32],
        output_auths: &[[u8; 32]],
        range_proof: &[u8],
        kernel_sig: &[u8; 64],
    ) -> Result<(), &'static str> {
        self.fold_cxfer_bound_inner(asset, target_chain_binding, input_outpoints, input_commitments, input_assets, txid, output_commitments_compressed, output_paths, output_vouts, output_auths, range_proof, kernel_sig, false)
    }

    /// `fold_cxfer_bound` for a caller that has ALREADY run `verify_cxfer_conservation` on exactly these arguments (the
    /// relay guest and the assembler gate on it to decide whether to read the output witnesses): it does not run the
    /// kernel and range verification a second time, which would double the proving cycles of every 0x39 transfer.
    #[allow(clippy::too_many_arguments)]
    pub fn fold_cxfer_bound_conservation_checked(
        &mut self,
        asset: &[u8; 32],
        target_chain_binding: &[u8; 32],
        input_outpoints: &[([u8; 32], u32)],
        input_commitments: &[Point],
        input_assets: &[[u8; 32]],
        txid: &[u8; 32],
        output_commitments_compressed: &[[u8; 33]],
        output_paths: &[Vec<[u8; 32]>],
        output_vouts: &[u32],
        output_auths: &[[u8; 32]],
        range_proof: &[u8],
        kernel_sig: &[u8; 64],
    ) -> Result<(), &'static str> {
        self.fold_cxfer_bound_inner(asset, target_chain_binding, input_outpoints, input_commitments, input_assets, txid, output_commitments_compressed, output_paths, output_vouts, output_auths, range_proof, kernel_sig, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_cxfer_bound_inner(
        &mut self,
        asset: &[u8; 32],
        target_chain_binding: &[u8; 32],
        input_outpoints: &[([u8; 32], u32)],
        input_commitments: &[Point],
        input_assets: &[[u8; 32]],
        txid: &[u8; 32],
        output_commitments_compressed: &[[u8; 33]],
        output_paths: &[Vec<[u8; 32]>],
        output_vouts: &[u32],
        output_auths: &[[u8; 32]],
        range_proof: &[u8],
        kernel_sig: &[u8; 64],
        conservation_checked: bool,
    ) -> Result<(), &'static str> {
        let n = output_commitments_compressed.len();
        if output_paths.len() != n || output_vouts.len() != n || output_auths.len() != n {
            return Err("cxfer-bound fold: output witness length mismatch");
        }
        if input_assets.len() != input_commitments.len() {
            return Err("cxfer-bound fold: input asset length mismatch");
        }
        // A note needs a real spend authority: a key that is not on the curve (or the zero key of a missing or non-P2TR
        // output) has no owner. Refused BEFORE anything is appended, so a refusal leaves the state untouched.
        if !output_auths.iter().all(crate::xonly_key_valid) {
            return Err("cxfer-bound fold: spend key is not a curve point (output missing, not P2TR, or off the curve)");
        }
        if input_assets.iter().any(|a| a != asset) {
            return Err("cxfer-bound fold: non-asset-preserving (input asset != envelope asset)");
        }
        if !conservation_checked
            && !verify_cxfer_conservation(asset, input_outpoints, input_commitments, output_commitments_compressed, range_proof, kernel_sig)
        {
            return Err("cxfer-bound fold: tx does not conserve value (kernel/range)");
        }
        for i in 0..n {
            let commitment = &output_commitments_compressed[i];
            let note_leaf = reflected_note_leaf_bound(asset, commitment, &output_auths[i], target_chain_binding)
                .ok_or("cxfer-bound fold: output commitment not a curve point")?;
            let ch = commitment_hash_compressed(commitment).ok_or("cxfer-bound fold: output commitment not a curve point")?;
            let outpoint = outpoint_key(txid, output_vouts[i]);
            self.fold_output(&note_leaf, &output_paths[i], &outpoint, &ch, asset, &output_auths[i], 1)?;
        }
        Ok(())
    }

    /// Fold an Ethereum -> Bitcoin cross-out mint (0x6F) into the pool, ONLY if the cross-out is an entry of the gate's log
    /// whose time is not later than the block's cutoff (the state's `cutoff` after `advance_block_time` for that block).
    /// A mint that comes before its entry is admissible folds nothing and is not consumed, so it can be broadcast again. The minted note must be exactly the escrowed
    /// `units` as a transparent commitment (units*H, zero blinding), since the gate cannot check secp256k1 and the
    /// escrow is public. Skip-not-panic on every tx-controlled failure (a fake 0x6F folds nothing); ABORT on a lying
    /// prover witness (a false presence claim, a false replay claim, or a failed insert for a real, authorised
    /// cross-out), so a prover can neither skip a real mint nor fold a fake one.
    ///
    /// The fold is the four steps below, in this order, and the relay guest runs the same four reading each step's
    /// witness only when the step before it passed. What a transaction can force for free is therefore one set lookup:
    /// the consumed-set path is read only for an entry the block admits, and the curve work and the two append paths
    /// only for an admitted entry that has not been minted yet.
    #[allow(clippy::too_many_arguments)]
    pub fn fold_crossout(
        &mut self,
        asset: &[u8; 32],
        claim_id: &[u8; 32],
        cx: &[u8; 32],
        cy: &[u8; 32],
        units: u64,
        presence: &KvPresence,
        crossout_txid: &[u8; 32],
        vout: u32,
        dest_auth_key: &[u8; 32],
        note_path: &[[u8; 32]],
        c_low_value: &[u8; 32],
        c_low_next: &[u8; 32],
        c_low_index: u64,
        c_low_path: &[[u8; 32]],
        c_new_path: &[[u8; 32]],
    ) -> Result<(), &'static str> {
        if units == 0 {
            return Err("crossout fold: zero units");
        }
        let dest_commitment = match self.crossout_entry(asset, claim_id, cx, cy, units, presence, dest_auth_key) {
            Some(leaf) => leaf,
            None => return Ok(()), // no such entry, or not admissible at this block yet: fold nothing
        };
        if self.crossout_replayed(claim_id, c_low_value, c_low_next, c_low_index, c_low_path) {
            return Ok(());
        }
        Self::crossout_note_ok(cx, cy, units, dest_auth_key)?;
        self.crossout_mint(
            asset, claim_id, cx, cy, &dest_commitment, crossout_txid, vout, dest_auth_key, note_path, c_low_value, c_low_next,
            c_low_index, c_low_path, c_new_path,
        );
        Ok(())
    }

    /// Step 1 of a cross-out mint, hashes only: the note leaf this claim commits to, when the claim is an entry of the
    /// gate's log that this block admits; `None` when it names no entry, one the block does not admit yet, or zero
    /// units. ABORTS on a false presence claim (bad prover witness).
    #[allow(clippy::too_many_arguments)]
    pub fn crossout_entry(
        &self,
        asset: &[u8; 32],
        claim_id: &[u8; 32],
        cx: &[u8; 32],
        cy: &[u8; 32],
        units: u64,
        presence: &KvPresence,
        dest_auth_key: &[u8; 32],
    ) -> Option<[u8; 32]> {
        if units == 0 {
            return None;
        }
        let dest_commitment = btc_note_leaf(asset, cx, cy, dest_auth_key);
        let key = eth_crossout_leaf(&EthCrossOut {
            claim_id: *claim_id,
            dest_chain: DEST_CHAIN_BITCOIN,
            dest_commitment,
            asset_id: *asset,
            units,
        });
        let entry = kv_presence(&self.crossout_set_root, &key, presence)
            .expect("crossout: prover's presence claim is false (bad witness)");
        match entry {
            Some(time) if word_time(&time) <= self.cutoff => Some(dest_commitment),
            _ => None,
        }
    }

    /// Step 2, hashes only, for an admitted entry: a replay (another mint transaction for a claim already minted) shows
    /// the claim itself as the consumed set's leaf, which no real insert can; it folds nothing. ABORTS when that
    /// membership claim is false (bad prover witness).
    pub fn crossout_replayed(
        &self,
        claim_id: &[u8; 32],
        c_low_value: &[u8; 32],
        c_low_next: &[u8; 32],
        c_low_index: u64,
        c_low_path: &[[u8; 32]],
    ) -> bool {
        if c_low_value != claim_id {
            return false;
        }
        assert!(
            imt_membership(&self.consumed_crossout_root, claim_id, c_low_next, c_low_index, c_low_path),
            "crossout: claimed-replay claim_id not in consumed set (bad prover witness)"
        );
        true
    }

    /// Step 3, the only curve work, for an admitted entry not yet minted: the mint's output 0 carries a key on the
    /// curve, and the note is exactly units*H. Being equal to a point computed here also puts (cx, cy) on the curve.
    pub fn crossout_note_ok(cx: &[u8; 32], cy: &[u8; 32], units: u64, dest_auth_key: &[u8; 32]) -> Result<(), &'static str> {
        if !crate::xonly_key_valid(dest_auth_key) {
            return Err("crossout fold: destination key is not a curve point (mint output 0 not P2TR, or off the curve)");
        }
        let (vx, vy) = pedersen_commit_xy(units, &[0u8; 32]);
        if cx != &vx || cy != &vy {
            return Err("crossout fold: commitment is not units*H (value does not match the escrowed units)");
        }
        Ok(())
    }

    /// Step 4: consume the claim and append its note. Reached only for a real, authorised, fresh cross-out, so anything
    /// that fails here is a bad prover witness and ABORTS.
    #[allow(clippy::too_many_arguments)]
    pub fn crossout_mint(
        &mut self,
        asset: &[u8; 32],
        claim_id: &[u8; 32],
        cx: &[u8; 32],
        cy: &[u8; 32],
        dest_commitment: &[u8; 32],
        crossout_txid: &[u8; 32],
        vout: u32,
        dest_auth_key: &[u8; 32],
        note_path: &[[u8; 32]],
        c_low_value: &[u8; 32],
        c_low_next: &[u8; 32],
        c_low_index: u64,
        c_low_path: &[[u8; 32]],
        c_new_path: &[[u8; 32]],
    ) {
        let new_consumed = imt_insert_transition(
            &self.consumed_crossout_root, claim_id, c_low_value, c_low_next, c_low_index, c_low_path,
            self.consumed_crossout_count, c_new_path,
        )
        .expect("crossout: fresh consumed-set insert failed (bad prover witness)");
        let outpoint = outpoint_key(crossout_txid, vout);
        let ch = commitment_hash(cx, cy);
        self.fold_output(dest_commitment, note_path, &outpoint, &ch, asset, dest_auth_key, 0)
            .expect("crossout: note append failed after a valid cross-out (bad prover witness)");
        self.consumed_crossout_root = new_consumed;
        self.consumed_crossout_count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kn;

    const GATE: [u8; 20] = [0x5e; 20];

    fn word(b: u8) -> [u8; 32] {
        [b; 32]
    }
    fn u64_word(n: u64) -> [u8; 32] {
        time_word(n)
    }

    /// The deployment's genesis resume digests, computed independently on the Solidity side with `cast keccak` from the deploy
    /// script's constants (not from this code). Both sides must agree byte for byte, or the first proof can never verify.
    #[test]
    fn the_genesis_digests_match_the_solidity_deploy_script() {
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(GateScan::genesis_at(0).digest()), "26b868992915e39333cedff30634e6f48fa14f3cce807b7c0e158fd871d9a2e7");
        assert_eq!(hex(GateScan::genesis_at(880_000).digest()), "55278806a72822c52f848087379fd0289c884416c0fe7939fab256f362806acc");
    }

    #[test]
    fn genesis_at_pins_the_start_height() {
        assert_eq!(GateScan::genesis_at(0).digest(), GateScan::genesis().digest());
        assert_ne!(GateScan::genesis_at(900_000).digest(), GateScan::genesis().digest(), "the start height is in the resume digest");
        assert_eq!(GateScan::genesis_at(900_000).height, 900_000);
        assert_eq!(GateScan::genesis_at(900_000).live.len(), 0, "a deploy resume state has an empty live set");
    }

    #[test]
    fn chain_binding_is_keccak_of_chain_id_and_gate() {
        let b = gate_chain_binding(1, &GATE);
        assert_eq!(b, gate_chain_binding(1, &GATE));
        assert_ne!(b, gate_chain_binding(11155111, &GATE), "the chain id is bound");
        assert_ne!(b, gate_chain_binding(1, &[0x5f; 20]), "the gate address is bound");
        // abi.encodePacked(uint256, address): a 32-byte big-endian chain id then the 20 raw address bytes.
        let mut raw = [0u8; 52];
        raw[31] = 1;
        raw[32..].copy_from_slice(&GATE);
        assert_eq!(b, keccak_bytes(&raw));
    }

    fn entry(tag: u8, time: u64) -> CrossOutEntry {
        CrossOutEntry { claim_id: word(tag), dest_commitment: word(0xd0), bridge_id: word(0xb1), units: 1000, time }
    }

    /// The honest insert witness for `key` against `set`.
    fn insert_witness(set: &UtxoAccumulator, key: &[u8; 32]) -> KvInsert {
        use crate::gate_mirror::keccak_path;
        let leaves = set.leaves();
        if let Some((i, next, value)) = set.membership(key) {
            return KvInsert { low_key: *key, low_next: next, low_value: value, low_index: i as u64, low_path: keccak_path(&leaves, i as u64), new_path: vec![[0; 32]; 32] };
        }
        let (i, k, n, v) = set.low(key).unwrap();
        let mut interm = leaves.clone();
        interm[i] = crate::utxo_leaf(&k, key, &v);
        KvInsert { low_key: k, low_next: n, low_value: v, low_index: i as u64, low_path: keccak_path(&leaves, i as u64), new_path: keccak_path(&interm, leaves.len() as u64) }
    }

    fn presence(set: &UtxoAccumulator, key: &[u8; 32]) -> KvPresence {
        use crate::gate_mirror::keccak_path;
        let leaves = set.leaves();
        match set.membership(key) {
            Some((i, next, value)) => KvPresence { is_member: true, low_key: *key, next, value, index: i as u64, path: keccak_path(&leaves, i as u64) },
            None => {
                let (i, k, n, v) = set.low(key).unwrap();
                KvPresence { is_member: false, low_key: k, next: n, value: v, index: i as u64, path: keccak_path(&leaves, i as u64) }
            }
        }
    }

    #[test]
    fn taking_in_an_entry_extends_the_hash_and_stores_its_time() {
        let cb = word(0xcb);
        let mut st = GateScan::genesis();
        let mut set = UtxoAccumulator::new();
        let mut hash = [0u8; 32];
        for (i, e) in [entry(1, 100), entry(2, 100), entry(3, 250)].iter().enumerate() {
            st.ingest_crossout(&cb, e, &insert_witness(&set, &e.key())).unwrap();
            set.insert(&e.key(), &time_word(e.time));
            hash = crossout_log_hash(&cb, &hash, e);
            assert_eq!((st.crossout_count, st.crossout_hash, st.crossout_set_root), (i as u64 + 1, hash, set.root()));
        }
        let e = entry(2, 100);
        assert_eq!(kv_presence(&st.crossout_set_root, &e.key(), &presence(&set, &e.key())), Some(Some(time_word(100))));
    }

    #[test]
    fn every_field_of_an_entry_and_its_position_change_the_hash() {
        let (cb, e) = (word(0xcb), entry(1, 100));
        let base = crossout_log_hash(&cb, &[0; 32], &e);
        for other in [
            CrossOutEntry { claim_id: word(9), ..e },
            CrossOutEntry { dest_commitment: word(9), ..e },
            CrossOutEntry { bridge_id: word(9), ..e },
            CrossOutEntry { units: 1001, ..e },
            CrossOutEntry { time: 99, ..e },
        ] {
            assert_ne!(crossout_log_hash(&cb, &[0; 32], &other), base);
        }
        assert_ne!(crossout_log_hash(&word(0xcc), &[0; 32], &e), base);
        assert_ne!(crossout_log_hash(&cb, &word(1), &e), base);
    }

    /// The running hash of three cross-outs exactly as `BridgeGate.crossOut` computes it. The same fixture is read by
    /// BridgeGateLog.t.sol, which makes the three cross-outs on a gate at this address and compares its storage.
    #[test]
    fn the_running_hash_matches_the_shared_solidity_vector() {
        use sha2::{Digest, Sha256};
        let gate = GATE;
        let cb = gate_chain_binding(1, &gate);
        let mut pre = b"tacit-evm-token-v2".to_vec();
        pre.extend_from_slice(&1u64.to_be_bytes());
        pre.extend_from_slice(&gate);
        pre.extend_from_slice(&[0u8; 20]);
        let bridge_id: [u8; 32] = Sha256::digest(&pre).into();
        let dest = keccak_bytes(b"bitcoin-note-leaf");
        let mut hash = [0u8; 32];
        let mut out = String::new();
        for (nf, units, time) in [(11u64, 100_000_000u64, 1_750_000_000u64), (12, 200_000_000, 1_750_000_000), (13, 7, 1_750_000_777)] {
            let claim_id = kn(&[&1u16.to_be_bytes(), &dest, &u64_word(nf), &bridge_id]);
            hash = crossout_log_hash(&cb, &hash, &CrossOutEntry { claim_id, dest_commitment: dest, bridge_id, units, time });
            out.extend(hash.iter().map(|b| format!("{b:02x}")));
        }
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../poolv2/test/fixtures/crossout-log.hex");
        if let Ok(dir) = std::env::var("EMIT_GATE_PV_DIR") {
            std::fs::write(format!("{dir}/crossout-log.hex"), &out).unwrap();
        }
        assert_eq!(out, std::fs::read_to_string(path).expect("shared vector").trim());
    }

    #[test]
    fn a_key_already_in_the_set_keeps_its_time() {
        let cb = word(0xcb);
        let mut st = GateScan::genesis();
        let mut set = UtxoAccumulator::new();
        let e = entry(1, 100);
        st.ingest_crossout(&cb, &e, &insert_witness(&set, &e.key())).unwrap();
        set.insert(&e.key(), &time_word(100));
        let later = entry(1, 500);
        st.ingest_crossout(&cb, &later, &insert_witness(&set, &e.key())).unwrap();
        assert_eq!((st.crossout_count, st.crossout_set_count, st.crossout_set_root), (2, 2, set.root()));
    }

    #[test]
    fn a_bad_insert_witness_changes_nothing() {
        let cb = word(0xcb);
        let mut st = GateScan::genesis();
        let set = UtxoAccumulator::new();
        let e = entry(1, 100);
        let before = st.digest();
        let mut w = insert_witness(&set, &e.key());
        w.low_path[0][0] ^= 1;
        assert!(st.ingest_crossout(&cb, &e, &w).is_err());
        let mut dup = insert_witness(&set, &e.key());
        dup.low_key = e.key();
        assert!(st.ingest_crossout(&cb, &e, &dup).is_err());
        assert_eq!(st.digest(), before);
    }

    #[test]
    fn a_presence_claim_verifies_only_when_it_is_true() {
        let mut set = UtxoAccumulator::new();
        for t in 1..=12u8 {
            set.insert(&kn(&[&[t]]), &time_word(t as u64));
        }
        let root = set.root();
        let here = kn(&[&[5u8]]);
        let absent = kn(&[&[99u8]]);
        assert_eq!(kv_presence(&root, &here, &presence(&set, &here)), Some(Some(time_word(5))));
        assert_eq!(kv_presence(&root, &absent, &presence(&set, &absent)), Some(None));
        // a member's own leaf, offered as a non-membership proof for it
        let mut w = presence(&set, &here);
        w.is_member = false;
        assert_eq!(kv_presence(&root, &here, &w), None);
        // every leaf of the tree, offered as the straddling leaf of a present key
        for t in 0..=12u8 {
            let k = if t == 0 { [0u8; 32] } else { kn(&[&[t]]) };
            let mut w = if t == 0 {
                let leaves = set.leaves();
                let (i, _, _) = set.membership(&[0; 32]).unwrap();
                let (_, next, value) = set.membership(&[0; 32]).unwrap();
                KvPresence { is_member: false, low_key: k, next, value, index: i as u64, path: crate::gate_mirror::keccak_path(&leaves, i as u64) }
            } else {
                presence(&set, &k)
            };
            w.is_member = false;
            assert_eq!(kv_presence(&root, &here, &w), None, "leaf {t}");
        }
        // a different value for a member
        let mut w = presence(&set, &here);
        w.value = time_word(1);
        assert_eq!(kv_presence(&root, &here, &w), None);
        // a membership claim for an absent key
        let mut w = presence(&set, &absent);
        w.is_member = true;
        assert_eq!(kv_presence(&root, &absent, &w), None);
    }

    fn header_at(time: u32) -> [u8; 80] {
        let mut h = [0u8; 80];
        h[68..72].copy_from_slice(&time.to_le_bytes());
        h
    }

    #[test]
    fn the_cutoff_is_the_running_maximum_of_the_median_of_the_last_eleven_header_times() {
        let mut st = GateScan::genesis();
        for i in 1..=5u32 {
            assert_eq!(st.advance_block_time(&header_at(1000 + i)), 0, "fewer than six blocks: median is zero");
        }
        assert_eq!(st.advance_block_time(&header_at(1006)), 0, "a median inside the margin of zero");
        let mut st = GateScan::genesis();
        let m = ADMIT_MARGIN as u32;
        for i in 1..=5u32 {
            st.advance_block_time(&header_at(m + 1000 + i));
        }
        assert_eq!(st.advance_block_time(&header_at(m + 1006)), 1001);
        let mut times: Vec<u32> = (m + 1001..=m + 1006).collect();
        for i in 0..200u32 {
            let t = m + 2000 + (kn(&[&i.to_be_bytes()])[0] as u32) * 7 + i;
            times.push(t);
            let mut last: Vec<u32> = times.iter().rev().take(11).copied().collect();
            last.resize(11, 0);
            last.sort_unstable();
            let before = st.cutoff;
            assert_eq!(st.advance_block_time(&header_at(t)), before.max((last[5] as u64).saturating_sub(ADMIT_MARGIN)));
        }
    }

    /// The latest a header can be stamped is real time plus two hours. Even a window full of such headers admits only
    /// entries that are not newer than the block.
    #[test]
    fn a_block_admits_no_entry_newer_than_itself_whatever_its_median() {
        let mined: u64 = 1_800_000_000;
        let stamp = (mined + ADMIT_MARGIN) as u32;
        let mut st = GateScan::genesis();
        for _ in 0..MTP_WINDOW {
            st.advance_block_time(&header_at(stamp));
            assert!(st.cutoff <= mined);
        }
        assert_eq!(st.cutoff, mined);

        let (asset, owner, units) = (word(0xb1), word(0x44), 1000u64);
        let (cx, cy) = pedersen_commit_xy(units, &[0u8; 32]);
        for (time, admitted) in [(mined + 1, false), (mined + 3600, false), (mined + ADMIT_MARGIN, false), (mined, true)] {
            let mut s = GateScan { block_times: st.block_times, cutoff: st.cutoff, ..GateScan::genesis() };
            let e = CrossOutEntry { claim_id: word(7), dest_commitment: btc_note_leaf(&asset, &cx, &cy, &owner), bridge_id: asset, units, time };
            let mut set = UtxoAccumulator::new();
            s.ingest_crossout(&word(0xcb), &e, &insert_witness(&set, &e.key())).unwrap();
            set.insert(&e.key(), &time_word(time));
            let consumed = crate::ImtAccumulator::new();
            let (lv, ln, li, lp, np) = crate::gate_mirror::imt_insert_or_dup(&consumed, &e.claim_id);
            let path = crate::KeccakTreeAccumulator::new().append_path();
            s.fold_crossout(&asset, &e.claim_id, &cx, &cy, units, &presence(&set, &e.key()), &word(0x11), 0, &owner, &path, &lv, &ln, li, &lp, &np).unwrap();
            assert_eq!(s.note_count, admitted as u64, "entry at mined{:+}", time as i64 - mined as i64);
        }
    }

    /// A cross-out whose destination key is not on the curve mints nothing and consumes nothing.
    #[test]
    fn a_crossout_to_a_key_off_the_curve_mints_nothing() {
        let (asset, units) = (word(0xb1), 1000u64);
        let (cx, cy) = pedersen_commit_xy(units, &[0u8; 32]);
        for (owner, mints) in [(word(0x61), false), (word(0x44), true)] {
            let mut s = GateScan { cutoff: 5000, ..GateScan::genesis() };
            let e = CrossOutEntry { claim_id: word(7), dest_commitment: btc_note_leaf(&asset, &cx, &cy, &owner), bridge_id: asset, units, time: 5000 };
            let mut set = UtxoAccumulator::new();
            s.ingest_crossout(&word(0xcb), &e, &insert_witness(&set, &e.key())).unwrap();
            set.insert(&e.key(), &time_word(5000));
            let consumed = crate::ImtAccumulator::new();
            let (lv, ln, li, lp, np) = crate::gate_mirror::imt_insert_or_dup(&consumed, &e.claim_id);
            let path = crate::KeccakTreeAccumulator::new().append_path();
            let before = s.digest();
            let r = s.fold_crossout(&asset, &e.claim_id, &cx, &cy, units, &presence(&set, &e.key()), &word(0x11), 0, &owner, &path, &lv, &ln, li, &lp, &np);
            assert_eq!(r.is_ok(), mints);
            assert_eq!(s.note_count, mints as u64);
            if !mints { assert_eq!(s.digest(), before, "a refused fold leaves the state untouched"); }
        }
    }

    /// A claim the log does not hold is dropped on the set lookup alone: bytes that are no curve point, for the note and
    /// for the key, fold nothing, and no other witness is looked at.
    #[test]
    fn a_claim_the_log_does_not_hold_is_dropped_on_the_lookup_alone() {
        let (asset, junk, units) = (word(0xb1), word(0x61), 1000u64);
        let mut s = GateScan { cutoff: 5000, ..GateScan::genesis() };
        let held = entry(7, 5000);
        let mut set = UtxoAccumulator::new();
        s.ingest_crossout(&word(0xcb), &held, &insert_witness(&set, &held.key())).unwrap();
        set.insert(&held.key(), &time_word(5000));
        let fake = CrossOutEntry { claim_id: word(8), dest_commitment: btc_note_leaf(&asset, &junk, &junk, &junk), bridge_id: asset, units, time: 5000 };
        let before = s.digest();
        assert_eq!(s.crossout_entry(&asset, &fake.claim_id, &junk, &junk, units, &presence(&set, &fake.key()), &junk), None);
        s.fold_crossout(&asset, &fake.claim_id, &junk, &junk, units, &presence(&set, &fake.key()), &word(0x11), 0, &junk, &[], &[0u8; 32], &[0u8; 32], 0, &[], &[])
            .unwrap();
        assert_eq!(s.digest(), before);
    }

    /// The curve step refuses a key off the curve and a note that is not units*H, and takes the real one.
    #[test]
    fn the_note_check_takes_only_units_times_h_under_a_key_on_the_curve() {
        let units = 1000u64;
        let (cx, cy) = pedersen_commit_xy(units, &[0u8; 32]);
        let (ox, oy) = pedersen_commit_xy(units + 1, &[0u8; 32]);
        assert!(GateScan::crossout_note_ok(&cx, &cy, units, &word(0x44)).is_ok());
        assert!(GateScan::crossout_note_ok(&cx, &cy, units, &word(0x61)).is_err(), "key off the curve");
        assert!(GateScan::crossout_note_ok(&ox, &oy, units, &word(0x44)).is_err(), "another value");
        assert!(GateScan::crossout_note_ok(&cx, &oy, units, &word(0x44)).is_err(), "not a point at all");
        assert!(GateScan::crossout_note_ok(&word(0x61), &word(0x61), units, &word(0x44)).is_err(), "not a point at all");
    }

    /// A prover cannot call a fresh claim a replay to skip its mint.
    #[test]
    #[should_panic(expected = "claimed-replay claim_id not in consumed set")]
    fn a_false_replay_claim_aborts() {
        let s = GateScan::genesis();
        let claim = word(7);
        s.crossout_replayed(&claim, &claim, &[0u8; 32], 0, &[[0u8; 32]; 32]);
    }

    #[test]
    fn one_far_future_header_does_not_move_the_cutoff() {
        let mut st = GateScan { block_times: [5000; MTP_WINDOW], cutoff: 5000, ..GateScan::genesis() };
        assert_eq!(st.advance_block_time(&header_at(u32::MAX)), 5000);
    }

    #[test]
    fn fold_cxfer_bound_refuses_a_zero_spend_key_and_changes_nothing() {
        let f: serde_json::Value = serde_json::from_str(include_str!("../../fixtures/cxfer_conservation_diff.json")).unwrap();
        let v = f["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str() == Some("conserving_m1")).expect("vector");
        let unhex = |s: &str| hex::decode(s.trim_start_matches("0x")).unwrap();
        let asset: [u8; 32] = unhex(v["asset"].as_str().unwrap()).try_into().unwrap();
        let in_txid: [u8; 32] = unhex(v["inputs"][0]["txid"].as_str().unwrap()).try_into().unwrap();
        let in_vout = v["inputs"][0]["vout"].as_u64().unwrap() as u32;
        let in_pt = crate::decompress(&unhex(v["inputs"][0]["commitment"].as_str().unwrap()).try_into().unwrap()).unwrap();
        let out_c: [u8; 33] = unhex(v["outsCompressed"][0].as_str().unwrap()).try_into().unwrap();
        let sig: [u8; 64] = unhex(v["kernelSig"].as_str().unwrap()).try_into().unwrap();
        let rp = unhex(v["rangeProof"].as_str().unwrap());
        let note_path = crate::KeccakTreeAccumulator::new().append_path();
        let fold = |st: &mut GateScan, auth: [u8; 32]| {
            st.fold_cxfer_bound(
                &asset, &[0x7c; 32], &[(in_txid, in_vout)], &[in_pt], &[asset], &[0x99; 32], &[out_c], &[note_path.clone()], &[0u32], &[auth], &rp, &sig,
            )
        };
        let mut st = GateScan::genesis();
        let before = st.digest();
        assert!(fold(&mut st, [0u8; 32]).is_err(), "a zero key is not a spend authority");
        assert!(fold(&mut st, [0x61; 32]).is_err(), "an x that is not on the curve is not a spend authority");
        assert_eq!(st.digest(), before, "a refused fold leaves the state untouched");
        fold(&mut st, [0x44; 32]).expect("the same transfer with a real key folds");
        assert_eq!(st.note_count, 1);
    }


    /// The scan digest is a wire format: every field moves it, the cursor's included.
    #[test]
    fn every_field_of_the_state_is_in_the_digest() {
        let mut base = GateScan::genesis_at(880_000);
        let d = base.digest();
        let c = Cursor { block_hash: word(1), n_tx: 9, tx: 2, vin: 3, n_spends: 4, spends_hash: word(5) };
        let mut seen = vec![d];
        let mut check = |f: &dyn Fn(&mut GateScan)| {
            let mut s = GateScan::genesis_at(880_000);
            f(&mut s);
            let x = s.digest();
            assert!(!seen.contains(&x));
            seen.push(x);
        };
        check(&|s| s.pool_root = word(9));
        check(&|s| s.note_count = 9);
        check(&|s| s.spent_root = word(9));
        check(&|s| s.spent_count = 9);
        check(&|s| s.live.insert(&word(1), (word(2), word(3), word(4), 1)));
        check(&|s| s.live.insert(&word(1), (word(2), word(3), word(4), 0)));
        check(&|s| s.burn_root = word(9));
        check(&|s| s.burn_count = 9);
        check(&|s| s.height = 9);
        check(&|s| s.crossout_set_root = word(9));
        check(&|s| s.crossout_set_count = 9);
        check(&|s| s.crossout_count = 9);
        check(&|s| s.crossout_hash = word(9));
        check(&|s| s.block_times[3] = 9);
        check(&|s| s.cutoff = 9);
        check(&|s| s.consumed_crossout_root = word(9));
        check(&|s| s.consumed_crossout_count = 9);
        check(&|s| s.cursor = Some(c));
        check(&|s| s.cursor = Some(Cursor { block_hash: word(7), ..c }));
        check(&|s| s.cursor = Some(Cursor { n_tx: 7, ..c }));
        check(&|s| s.cursor = Some(Cursor { tx: 7, ..c }));
        check(&|s| s.cursor = Some(Cursor { vin: 7, ..c }));
        check(&|s| s.cursor = Some(Cursor { n_spends: 7, ..c }));
        check(&|s| s.cursor = Some(Cursor { spends_hash: word(7), ..c }));
    }
}
