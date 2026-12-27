//! Pool S assembler: the HOST side of the gate's witness streams.
//!
//! [`GateAssembler`] mirrors the Bitcoin-side state the relay guest folds (the note tree, the spent set, the burn set, the
//! consumed-cross-out set, the live notes' openings) and, given Bitcoin blocks and the gate's cross-out log, writes the
//! relay guest's witness stream in exactly the order `gate_relay::run_relay` reads it, advancing its own `GateScan` through
//! the SAME fold functions the guest uses. It then builds the mint guest's stream from that mirror.
//!
//! Parity is the whole point, so it is checked, not assumed: every test replays the assembler's stream through
//! `run_relay` / `run_mint` (the same functions the guests run) and requires the committed bytes to equal what the
//! assembler predicted. Any divergence in item order, type or content panics at the exact item.
//!
//! NOT done here (the network edges): fetching Bitcoin blocks (an RPC/indexer), reading the gate's `CrossOutRecorded` logs
//! with their block timestamps, persisting the mirror between cycles, and converting `Item`s to
//! `SP1Stdin`. Those need a network and the SP1 SDK; this module is the deterministic core they feed.

use std::collections::BTreeMap;

use crate::eth_reflection::{eth_crossout_leaf, EthCrossOut, DEST_CHAIN_BITCOIN};
use crate::gate_mint::{write_mint_stream, MintWitness};
use crate::gate_relay::{bound_output_auths, tx_burns, encode_reflection_pv, spend_input, Outcome, TxSpends, MAX_ENVELOPE_SPENDS};
use crate::gate_scan::{gate_chain_binding, time_word, CrossOutEntry, Cursor, GateScan, KvInsert, KvPresence};
use crate::gate_stream::StreamWriter;
use crate::{
    bitcoin, bridge_burn_id, btc_note_leaf, btc_note_leaf_bound, canonical_output_vout, compressed_xy, from_affine_xy,
    imt_leaf, keccak_zeros, kn, outpoint_key, reflected_note_leaf_bound, utxo_leaf, Point,
    BURN_SOURCE_REFLECTED, KECCAK_TREE_DEPTH,
};

/// The depth-32 keccak Merkle sibling path of leaf `index` over `leaves` (missing leaves are the empty subtrees).
pub fn keccak_path(leaves: &[[u8; 32]], mut index: u64) -> Vec<[u8; 32]> {
    let zeros = keccak_zeros();
    let mut path = Vec::with_capacity(KECCAK_TREE_DEPTH);
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    for z in zeros.iter().take(KECCAK_TREE_DEPTH) {
        let sib = (index ^ 1) as usize;
        path.push(if sib < level.len() { level[sib] } else { *z });
        let mut next = Vec::with_capacity(level.len() / 2 + 1);
        let mut k = 0;
        while k * 2 < level.len() {
            let l = level[2 * k];
            let r = if 2 * k + 1 < level.len() { level[2 * k + 1] } else { *z };
            next.push(kn(&[&l, &r]));
            k += 1;
        }
        level = next;
        index >>= 1;
    }
    path
}

fn zero_path() -> Vec<[u8; 32]> {
    vec![[0u8; 32]; 32]
}

#[cfg(test)]
use crate::ImtAccumulator;

#[cfg(test)]
fn imt_leaves(acc: &ImtAccumulator) -> Vec<[u8; 32]> {
    acc.links().iter().map(|(v, n)| imt_leaf(v, n)).collect()
}

/// IMT insert witness for a key NOT in the set: `(low_value, low_next, low_index, low_path, new_path)`; or, for a key already
/// present, the membership-gated duplicate form the guests accept: `low_value == key`, `new_path` zeros. Recomputed from the
/// whole set on every call; the assembler itself uses [`HostSet`].
#[cfg(test)]
pub(crate) fn imt_insert_or_dup(acc: &ImtAccumulator, key: &[u8; 32]) -> ([u8; 32], [u8; 32], u64, Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let leaves = imt_leaves(acc);
    if let Some(i) = acc.links().iter().position(|(v, _)| v == key) {
        return (*key, acc.links()[i].1, i as u64, keccak_path(&leaves, i as u64), zero_path());
    }
    let (low_i, low_v, low_n) = acc.non_membership_low(key).expect("IMT straddling low leaf");
    let low_path = keccak_path(&leaves, low_i as u64);
    let mut interm = leaves.clone();
    interm[low_i] = imt_leaf(&low_v, key);
    (low_v, low_n, low_i as u64, low_path, keccak_path(&interm, leaves.len() as u64))
}

/// A depth-32 keccak Merkle tree with every level held, so a path and an update cost 32 steps at any size.
#[derive(Clone)]
struct HostTree {
    levels: Vec<Vec<[u8; 32]>>,
    zeros: [[u8; 32]; KECCAK_TREE_DEPTH],
}

impl HostTree {
    fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        let zeros = keccak_zeros();
        let mut levels = Vec::with_capacity(KECCAK_TREE_DEPTH + 1);
        levels.push(leaves);
        for (d, z) in zeros.iter().enumerate() {
            let up: Vec<[u8; 32]> = levels[d].chunks(2).map(|p| kn(&[&p[0], p.get(1).unwrap_or(z)])).collect();
            levels.push(up);
        }
        Self { levels, zeros }
    }
    fn len(&self) -> u64 {
        self.levels[0].len() as u64
    }
    fn root(&self) -> [u8; 32] {
        match self.levels[KECCAK_TREE_DEPTH].first() {
            Some(r) => *r,
            None => crate::keccak_merkle_root(&[]),
        }
    }
    fn path(&self, mut index: u64) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(KECCAK_TREE_DEPTH);
        for d in 0..KECCAK_TREE_DEPTH {
            out.push(*self.levels[d].get((index ^ 1) as usize).unwrap_or(&self.zeros[d]));
            index >>= 1;
        }
        out
    }
    /// Sets leaf `index`, which is an existing one or the next free one.
    fn set(&mut self, index: u64, leaf: [u8; 32]) {
        let mut i = index as usize;
        let mut h = leaf;
        for d in 0..=KECCAK_TREE_DEPTH {
            let level = &mut self.levels[d];
            if i == level.len() {
                level.push(h);
            } else {
                level[i] = h;
            }
            if d == KECCAK_TREE_DEPTH {
                break;
            }
            let sib = *level.get(i ^ 1).unwrap_or(&self.zeros[d]);
            h = if i & 1 == 0 { kn(&[&h, &sib]) } else { kn(&[&sib, &h]) };
            i >>= 1;
        }
    }
}

/// The host's copy of an indexed set the guests keep by root: the spent and consumed sets (leaves `keccak(value || next)`) or
/// the burn and cross-out sets (leaves `keccak(key || next || value)`). Produces insert, duplicate and presence witnesses.
#[derive(Clone)]
struct HostSet {
    kv: bool,
    /// key -> (leaf index, next key, value); holds the zero sentinel.
    links: BTreeMap<[u8; 32], (u64, [u8; 32], [u8; 32])>,
    tree: HostTree,
}

impl HostSet {
    fn new(kv: bool) -> Self {
        Self::with_keys(kv, &[])
    }
    /// A set already holding `keys` (strictly ascending, non-zero), each with a zero value.
    fn with_keys(kv: bool, keys: &[[u8; 32]]) -> Self {
        let z = [0u8; 32];
        let mut all = Vec::with_capacity(keys.len() + 1);
        all.push(z);
        all.extend_from_slice(keys);
        assert!(all.windows(2).all(|p| p[0] < p[1]), "keys ascend");
        let mut links = BTreeMap::new();
        let mut leaves = Vec::with_capacity(all.len());
        for (i, k) in all.iter().enumerate() {
            let next = *all.get(i + 1).unwrap_or(&z);
            leaves.push(Self::leaf(kv, k, &next, &z));
            links.insert(*k, (i as u64, next, z));
        }
        Self { kv, links, tree: HostTree::from_leaves(leaves) }
    }
    fn leaf(kv: bool, key: &[u8; 32], next: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
        if kv {
            utxo_leaf(key, next, value)
        } else {
            imt_leaf(key, next)
        }
    }
    fn root(&self) -> [u8; 32] {
        self.tree.root()
    }
    fn membership(&self, key: &[u8; 32]) -> Option<(u64, [u8; 32], [u8; 32])> {
        self.links.get(key).copied()
    }
    /// `(index, key, next, value)` of the leaf that straddles an absent `key`.
    fn low(&self, key: &[u8; 32]) -> (u64, [u8; 32], [u8; 32], [u8; 32]) {
        let (k, (i, n, v)) = self.links.range(..*key).next_back().expect("straddling low leaf");
        (*i, *k, *n, *v)
    }
    fn path(&self, index: u64) -> Vec<[u8; 32]> {
        self.tree.path(index)
    }
    /// Inserts `key` if absent and returns the witness `(low_key, low_next, low_value, low_index, low_path, new_path)`; for a key
    /// already present, the duplicate form (the entry's own leaf, `new_path` zeros) and no change.
    #[allow(clippy::type_complexity)]
    fn insert(&mut self, key: &[u8; 32], value: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32], u64, Vec<[u8; 32]>, Vec<[u8; 32]>) {
        if let Some((i, next, v)) = self.membership(key) {
            return (*key, next, v, i, self.path(i), zero_path());
        }
        let (li, lk, ln, lv) = self.low(key);
        let low_path = self.path(li);
        self.tree.set(li, Self::leaf(self.kv, &lk, key, &lv));
        self.links.get_mut(&lk).expect("low").1 = *key;
        let n = self.tree.len();
        let new_path = self.path(n);
        self.tree.set(n, Self::leaf(self.kv, key, &ln, value));
        self.links.insert(*key, (n, ln, *value));
        (lk, ln, lv, li, low_path, new_path)
    }
}

/// One Bitcoin block: its 80-byte header and ALL its transactions in order.
#[derive(Clone, Debug)]
pub struct Block {
    pub header: Vec<u8>,
    pub txs: Vec<Vec<u8>>,
}

/// A bridge-back request: which burned note to mint, and what the burner pinned.
#[derive(Clone, Debug)]
pub struct BurnRequest {
    pub spent_txid: [u8; 32],
    pub spent_vout: u32,
    pub asset: [u8; 32],
    pub cx: [u8; 32],
    pub cy: [u8; 32],
    pub auth_key: [u8; 32],
    pub bound: u8,
    pub total_units: u64,
    pub blinding: [u8; 32],
    pub units_out: u64,
    pub inner: [u8; 32],
    /// The discovery memo the burner pinned, whole: empty, or `gate_mint::POOL_MEMO_BYTES` long.
    pub memo: Vec<u8>,
    /// Who the burner allowed to collect the fee (zero = anyone).
    pub fee_to: [u8; 20],
}

#[derive(Clone)]
pub struct GateAssembler {
    pub gate_chain_id: u64,
    pub gate_address: [u8; 20],
    pub chain_binding: [u8; 32],
    /// The state the guest will hold after the cycles assembled so far (advanced through the guest's own folds).
    pub state: GateScan,
    notes: HostTree,
    spent: HostSet,
    burns: HostSet,
    consumed: HostSet,
    /// The gate's cross-out log as far as the mirror has been told of it, and the set of the entries already taken in.
    log: Vec<CrossOutEntry>,
    set: HostSet,
    /// `(Cx, Cy)` of every live note, by outpoint key: the opening the vin scan needs when the note is spent.
    openings: BTreeMap<[u8; 32], ([u8; 32], [u8; 32])>,
    /// The spends already detected in the transaction the state is stopped in.
    pending: TxSpends,
}

impl GateAssembler {
    /// A deployment's genesis: an empty state resumed at `start_height`.
    pub fn new(gate_chain_id: u64, gate_address: [u8; 20], start_height: u64) -> Self {
        Self {
            gate_chain_id,
            gate_address,
            chain_binding: gate_chain_binding(gate_chain_id, &gate_address),
            state: GateScan::genesis_at(start_height),
            notes: HostTree::from_leaves(Vec::new()),
            spent: HostSet::new(false),
            burns: HostSet::new(true),
            consumed: HostSet::new(false),
            log: Vec::new(),
            set: HostSet::new(true),
            openings: BTreeMap::new(),
            pending: TxSpends::default(),
        }
    }

    /// Appends the next entry of the gate's log to the mirror (read from `CrossOutRecorded`, with its block's timestamp).
    pub fn record_crossout(&mut self, e: CrossOutEntry) {
        assert!(self.log.last().is_none_or(|l| l.time <= e.time), "log times never decrease");
        self.log.push(e);
    }

    fn write_prior_state(&mut self, w: &mut StreamWriter) {
        let live_root = self.state.live.root();
        let s = &self.state;
        w.r32(&s.pool_root).u64(s.note_count).r32(&s.spent_root).u64(s.spent_count);
        w.r32(&live_root).u64(s.live.len());
        w.r32(&s.burn_root).u64(s.burn_count).u64(s.height);
        w.r32(&s.crossout_set_root).u64(s.crossout_set_count).u64(s.crossout_count).r32(&s.crossout_hash);
        for t in &s.block_times {
            w.u32(*t);
        }
        w.u64(s.cutoff);
        w.r32(&s.consumed_crossout_root).u64(s.consumed_crossout_count);
        match &s.cursor {
            None => {
                w.u32(0);
            }
            Some(c) => {
                w.u32(1).r32(&c.block_hash).u32(c.n_tx).u32(c.tx).u32(c.vin).u32(c.n_spends).r32(&c.spends_hash);
            }
        }
    }

    fn append_note(&mut self, leaf: [u8; 32]) {
        let n = self.notes.len();
        self.notes.set(n, leaf);
    }

    /// Puts `notes` synthetic live notes and `spent` synthetic spent nullifiers into the mirror and the state, for
    /// measuring how a proof's cost depends on the size of the state. Never part of a real deployment's history.
    #[doc(hidden)]
    pub fn seed_synthetic(&mut self, notes: u64, spent: u64) {
        assert!(self.state.live.is_empty() && self.state.note_count == 0 && self.state.spent_count == 1, "seed an empty mirror");
        let mut entries: Vec<([u8; 32], crate::gate_live::LiveValue)> = (0..notes)
            .map(|i| {
                let k = kn(&[b"synthetic-outpoint", &i.to_be_bytes()]);
                (k, (k, [0x11; 32], [0x44; 32], 1))
            })
            .collect();
        self.notes = HostTree::from_leaves(entries.iter().map(|e| e.0).collect());
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        self.state.live = crate::gate_live::LiveTree::from_sorted(&entries);
        self.state.note_count = notes;
        self.state.pool_root = self.notes.root();
        drop(entries);
        let mut nus: Vec<[u8; 32]> = (0..spent).map(|i| kn(&[b"synthetic-nullifier", &i.to_be_bytes()])).collect();
        nus.sort_unstable();
        self.spent = HostSet::with_keys(false, &nus);
        self.state.spent_count = spent + 1;
        self.state.spent_root = self.spent.root();
    }

    /// Records the opening of a live note the mirror did not create itself (synthetic states).
    #[doc(hidden)]
    pub fn seed_note(&mut self, txid: &[u8; 32], vout: u32, asset: &[u8; 32], auth: &[u8; 32], bound: u8, cx: [u8; 32], cy: [u8; 32]) {
        let key = outpoint_key(txid, vout);
        self.state.live.insert(&key, (crate::commitment_hash(&cx, &cy), *asset, *auth, bound));
        self.openings.insert(key, (cx, cy));
    }

    /// The height the next proof that reads blocks starts at.
    pub fn next_anchor(&self) -> u64 {
        match self.state.cursor {
            Some(_) => self.state.height,
            None => self.state.height + 1,
        }
    }

    /// The cutoff the state will hold after `blocks`: the gate's log must be taken in at least through this time. When the
    /// state is stopped inside a block, `blocks[0]` is that block and its time is already counted.
    pub fn cutoff_after(&self, blocks: &[Block]) -> u64 {
        let mut probe = GateScan { block_times: self.state.block_times, cutoff: self.state.cutoff, ..GateScan::genesis() };
        for b in blocks.iter().skip(self.state.cursor.is_some() as usize) {
            probe.advance_block_time(&b.header);
        }
        probe.cutoff
    }

    /// Writes the relay guest's stream for one batch of consecutive blocks starting at `anchor_height`, taking in exactly
    /// the log entries the batch needs (every entry not later than its cutoff), advancing the mirror, and returns the
    /// `ReflectionPV` bytes the guest must commit. The log given so far must be complete through `cutoff_after(blocks)`.
    /// From a state stopped inside a block, `blocks[0]` is that block and the batch finishes it.
    /// Panics on any input the guest would refuse (an invalid header chain, an incomplete block, a bad witness commitment).
    pub fn assemble_relay(&mut self, w: &mut StreamWriter, anchor_height: u64, blocks: &[Block]) -> Vec<u8> {
        self.assemble_relay_until(w, None, anchor_height, blocks, None)
    }

    /// As [`Self::assemble_relay`], taking the log in up to `upto` entries (never fewer than already taken). A prover may
    /// take in more than the batch needs, to spread a large log over several proofs; taking in fewer than
    /// `cutoff_after(blocks)` requires yields public values the gate refuses.
    pub fn assemble_relay_through(&mut self, w: &mut StreamWriter, upto: u64, anchor_height: u64, blocks: &[Block]) -> Vec<u8> {
        self.assemble_relay_until(w, Some(upto), anchor_height, blocks, None)
    }

    fn write_entries(&mut self, w: &mut StreamWriter, upto: u64) {
        let cb = self.chain_binding;
        let from = self.state.crossout_count;
        let upto = upto.max(from);
        w.u32((upto - from) as u32);
        for i in from..upto {
            let e = self.log[i as usize];
            let (lk, ln, lv, li, lp, np) = self.set.insert(&e.key(), &time_word(e.time));
            w.r32(&e.claim_id).r32(&e.dest_commitment).r32(&e.bridge_id).u64(e.units).u64(e.time);
            w.r32(&lk).r32(&ln).r32(&lv).u64(li).path(&lp).path(&np);
            self.state
                .ingest_crossout(&cb, &e, &KvInsert { low_key: lk, low_next: ln, low_value: lv, low_index: li, low_path: lp, new_path: np })
                .expect("cross-out log fold");
        }
    }

    /// A proof that only takes in log entries, up to `upto`. Used to split a backlog too large for one proof.
    pub fn assemble_log(&mut self, w: &mut StreamWriter, upto: u64) -> Vec<u8> {
        assert!(self.state.cursor.is_none(), "a proof with no blocks starts between blocks");
        assert!(upto > self.state.crossout_count, "a proof with no blocks takes in at least one entry");
        let anchor = self.next_anchor();
        w.u64(self.gate_chain_id).bytes(&self.gate_address);
        self.write_prior_state(w);
        let prior_digest = self.state.digest();
        self.write_entries(w, upto);
        w.u64(anchor).u32(0);
        encode_reflection_pv(&self.chain_binding, &prior_digest, &mut self.state, &Outcome::LogOnly)
    }

    /// The general form: take the log in up to `upto` (`None`: exactly what `blocks` need) and fold `blocks`, stopping before
    /// input `vin` of transaction `tx` of the (then only) block when `stop` is `Some((tx, vin))`.
    pub fn assemble_relay_until(
        &mut self,
        w: &mut StreamWriter,
        upto: Option<u64>,
        anchor_height: u64,
        blocks: &[Block],
        stop: Option<(u32, u32)>,
    ) -> Vec<u8> {
        assert!(!blocks.is_empty(), "a reflection batch needs at least one block");
        assert!(stop.is_none() || blocks.len() == 1, "a proof that stops inside a block holds that block only");
        let cb = self.chain_binding;
        let upto = upto.unwrap_or_else(|| {
            let cutoff = self.cutoff_after(blocks);
            self.log.partition_point(|e| e.time <= cutoff) as u64
        });
        w.u64(self.gate_chain_id).bytes(&self.gate_address);
        self.write_prior_state(w);
        let prior_digest = self.state.digest();
        self.write_entries(w, upto);

        let headers: Vec<&[u8]> = blocks.iter().map(|b| b.header.as_slice()).collect();
        let tip_hash = bitcoin::verify_header_chain(&headers).expect("valid Bitcoin header chain");
        let prev_hash: [u8; 32] = blocks[0].header[4..36].try_into().unwrap();
        let first_hash = bitcoin::double_sha256(&blocks[0].header);
        assert_eq!(anchor_height, self.next_anchor(), "a batch must append exactly");
        let resume = self.state.cursor.take();
        if let Some(c) = &resume {
            assert!(c.block_hash == first_hash, "a resumed batch starts with the block it stopped in");
        }
        w.u64(anchor_height).u32(blocks.len() as u32);
        for b in blocks {
            w.bytes(&b.header);
        }

        // the block part of the stream, written aside: the live-set witness that precedes it is known only afterwards
        let mut body = StreamWriter::new();
        self.state.live.begin();
        let mut stopped: Option<Cursor> = None;
        for (bi, block) in blocks.iter().enumerate() {
            let resumed = if bi == 0 { resume } else { None };
            let txids: Vec<[u8; 32]> = block.txs.iter().map(|t| bitcoin::compute_txid(t).expect("well-formed tx")).collect();
            assert_eq!(
                bitcoin::compute_merkle_root_checked(&txids),
                Some(bitcoin::extract_merkle_root(&block.header)),
                "block {bi}: txs are not the complete block"
            );
            assert!(bitcoin::is_coinbase(&block.txs[0]), "block {bi}: tx[0] is not a coinbase");
            let tx_refs: Vec<&[u8]> = block.txs.iter().map(|t| t.as_slice()).collect();
            let witness_committed = match bitcoin::verify_witness_commitment(&tx_refs) {
                Some(true) => true,
                Some(false) => panic!("block {bi}: witness commitment mismatch"),
                None => false,
            };
            body.u32(block.txs.len() as u32);
            for t in &block.txs {
                body.bytes(t);
            }
            if resumed.is_none() {
                self.state.height = anchor_height + bi as u64;
                self.state.advance_block_time(&block.header);
            }
            let first_tx = resumed.map_or(0, |c| c.tx);
            'txs: for ti in first_tx..block.txs.len() as u32 {
                let tx = &block.txs[ti as usize];
                let inputs = bitcoin::extract_inputs(tx).expect("tx inputs");
                let n_in = inputs.len() as u32;
                let (mut spent, first_vin) = match resumed {
                    Some(c) if ti == c.tx => {
                        let kept = std::mem::take(&mut self.pending);
                        if c.n_spends <= MAX_ENVELOPE_SPENDS {
                            for s in &kept.kept {
                                body.r32(&s.prev_txid).u32(s.prev_vout).u32(s.vin_index as u32);
                                body.r32(&s.nu).r32(&s.cx).r32(&s.cy).r32(&s.asset).r32(&s.auth_key).u8(s.bound);
                            }
                        }
                        assert!(kept.n == c.n_spends && kept.hash == c.spends_hash, "the mirror holds the stopped transaction's spends");
                        (kept, c.vin)
                    }
                    _ => (TxSpends::default(), 0),
                };
                let cursor_at = |vin: u32, spent: &TxSpends| Cursor { block_hash: first_hash, n_tx: block.txs.len() as u32, tx: ti, vin, n_spends: spent.n, spends_hash: spent.hash };
                for vi in first_vin..n_in {
                    if stop == Some((ti, vi)) {
                        stopped = Some(cursor_at(vi, &spent));
                        self.pending = spent;
                        break 'txs;
                    }
                    let openings = &mut self.openings;
                    let found = spend_input(&mut self.state, &cb, &inputs[vi as usize], vi as usize, |key| {
                        let (cx, cy) = openings.remove(key).expect("a live note has a recorded opening");
                        body.r32(&cx).r32(&cy);
                        (cx, cy)
                    });
                    let Some(s) = found else { continue };
                    let (sv, sn, _, si, sp, snew) = self.spent.insert(&s.nu, &[0u8; 32]);
                    body.r32(&sv).r32(&sn).u64(si).path(&sp).path(&snew);
                    if sv != s.nu {
                        self.state.fold_spent(&s.nu, &sv, &sn, si, &sp, &snew).expect("spent-set fold");
                    }
                    spent.push(s);
                }
                if stop == Some((ti, n_in)) {
                    stopped = Some(cursor_at(n_in, &spent));
                    self.pending = spent;
                    break 'txs;
                }
                if witness_committed && ti != 0 {
                    self.assemble_envelope(&mut body, &cb, tx, txids[ti as usize], &spent);
                }
            }
        }
        assert!(stop.is_none() || stopped.is_some(), "the stop point is not ahead in this block");
        self.state.cursor = stopped;

        w.bytes(&self.state.live.witness());
        match stop {
            None => {
                w.u32(0);
            }
            Some((t, v)) => {
                w.u32(1).u32(t).u32(v);
            }
        }
        w.items.extend(body.items);
        let outcome = if stopped.is_some() {
            Outcome::Partial { prev: prev_hash, tip: tip_hash }
        } else {
            Outcome::Blocks { prev: prev_hash, tip: tip_hash }
        };
        encode_reflection_pv(&cb, &prior_digest, &mut self.state, &outcome)
    }

    fn assemble_envelope(&mut self, w: &mut StreamWriter, cb: &[u8; 32], tx: &[u8], txid: [u8; 32], spent: &TxSpends) {
        let spends = &spent.kept;
        let env = bitcoin::extract_taproot_envelope(tx);
        let env = env.as_deref().unwrap_or(&[]);
        let mut transferred = false;

        if let Some(((target, asset, kernel_sig, commitments, range_proof), body_len, auth_sigs)) = bitcoin::parse_cxfer_bound_envelope_signed(env) {
            if spent.n >= 1 && spent.n <= MAX_ENVELOPE_SPENDS && target == *cb && spends.iter().all(|s| s.asset == asset) {
                let in_outpoints: Vec<([u8; 32], u32)> = spends.iter().map(|s| (s.prev_txid, s.prev_vout)).collect();
                let in_points: Vec<Point> = spends.iter().map(|s| from_affine_xy(&s.cx, &s.cy).expect("input xy")).collect();
                let in_assets: Vec<[u8; 32]> = spends.iter().map(|s| s.asset).collect();
                let vins: Vec<usize> = spends.iter().map(|s| s.vin_index).collect();
                let canon_vouts: Option<Vec<u32>> = (0..commitments.len()).map(|i| canonical_output_vout(0x39, i, commitments.len())).collect();
                if let Some((vouts, output_auths)) = canon_vouts.and_then(|v| bound_output_auths(tx, &v).map(|a| (v, a))) {
                    if bitcoin::note_inputs_sign_whole_tx(tx, &vins)
                        && crate::gate_relay::bound_transfer_authorized(spends, cb, &env[..body_len], &auth_sigs, &output_auths)
                        && crate::verify_cxfer_bound_conservation(&asset, &in_outpoints, &in_points, &commitments, &range_proof, &kernel_sig)
                    {
                        let mut paths: Vec<Vec<[u8; 32]>> = Vec::new();
                        for (i, c) in commitments.iter().enumerate() {
                            let leaf = reflected_note_leaf_bound(&asset, c, &output_auths[i], cb).expect("output commitment on curve");
                            let path = self.notes.path(self.notes.len());
                            w.path(&path);
                            paths.push(path);
                            self.append_note(leaf);
                        }
                        self.state
                            .fold_cxfer_bound_conservation_checked(&asset, cb, &in_outpoints, &in_points, &in_assets, &txid, &commitments, &paths, &vouts, &output_auths, &range_proof, &kernel_sig)
                            .expect("cxfer-bound fold");
                        for (i, c) in commitments.iter().enumerate() {
                            self.openings.insert(outpoint_key(&txid, vouts[i]), compressed_xy(c).expect("on curve"));
                        }
                        transferred = true;
                    }
                }
            }
        }

        if let Some((co_asset, claim_id, cx, cy, _owner, units)) = bitcoin::parse_crossout_mint_envelope(env) {
            let dest_auth_key = bitcoin::output_p2tr_xonly(tx, 0).unwrap_or([0u8; 32]);
            let dest_commitment = btc_note_leaf(&co_asset, &cx, &cy, &dest_auth_key);
            let co = EthCrossOut { claim_id, dest_chain: DEST_CHAIN_BITCOIN, dest_commitment, asset_id: co_asset, units };
            let leaf = eth_crossout_leaf(&co);
            let presence = match self.set.membership(&leaf) {
                Some((i, next, value)) => KvPresence { is_member: true, low_key: leaf, next, value, index: i, path: self.set.path(i) },
                None => {
                    let (li, lk, ln, lv) = self.set.low(&leaf);
                    KvPresence { is_member: false, low_key: lk, next: ln, value: lv, index: li, path: self.set.path(li) }
                }
            };
            w.u32(presence.is_member as u32).r32(&presence.low_key).r32(&presence.next).r32(&presence.value).u64(presence.index).path(&presence.path);
            let note_path = self.notes.path(self.notes.len());
            // The rest is written exactly as far as the guest reads it (`fold_envelope`): the consumed set's leaf for an
            // entry this block admits, then the two append paths when the claim is fresh and its note is good.
            let entry = units != 0
                && presence.is_member
                && u64::from_be_bytes(presence.value[24..].try_into().unwrap()) <= self.state.cutoff;
            // the consumed set changes only if the fold mints, so the witness is computed against a trial insert
            let admitted = entry
                && self.consumed.membership(&claim_id).is_none()
                && crate::xonly_key_valid(&dest_auth_key)
                && (cx, cy) == crate::pedersen_commit_xy(units, &[0u8; 32]);
            let (clv, cln, cli, clp, cnp) = if admitted {
                let (k, n, _, i, p, np) = self.consumed.insert(&claim_id, &[0u8; 32]);
                (k, n, i, p, np)
            } else {
                match self.consumed.membership(&claim_id) {
                    Some((i, next, _)) => (claim_id, next, i, self.consumed.path(i), zero_path()),
                    None => {
                        let (i, k, n, _) = self.consumed.low(&claim_id);
                        (k, n, i, self.consumed.path(i), zero_path())
                    }
                }
            };
            if entry {
                w.r32(&clv).r32(&cln).u64(cli).path(&clp);
                if admitted {
                    w.path(&cnp).path(&note_path);
                }
            }
            let before = self.state.note_count;
            let _ = self.state.fold_crossout(
                &co_asset, &claim_id, &cx, &cy, units, &presence, &txid, 0,
                &dest_auth_key, &note_path, &clv, &cln, cli, &clp, &cnp,
            );
            assert_eq!(self.state.note_count == before + 1, admitted, "mirror and fold agree on admission");
            if admitted {
                self.append_note(dest_commitment);
                self.openings.insert(outpoint_key(&txid, 0), (cx, cy));
            }
        }

        if !transferred {
            for (j, env_dest, env_target) in tx_burns(tx, spent, cb) {
                let s = &spends[j];
                let src_leaf = match s.bound {
                    1 => btc_note_leaf_bound(&s.asset, &s.cx, &s.cy, &s.auth_key, cb),
                    0 => btc_note_leaf(&s.asset, &s.cx, &s.cy, &s.auth_key),
                    _ => panic!("unknown live-set generation domain"),
                };
                let burn_id = bridge_burn_id(BURN_SOURCE_REFLECTED, &s.prev_txid, s.prev_vout, &src_leaf, &env_target);
                let (bk, bn, bv, bi, bp, bnew) = self.burns.insert(&burn_id, &env_dest);
                w.r32(&bk).r32(&bn).r32(&bv).u64(bi).path(&bp).path(&bnew);
                if bk != burn_id {
                    self.state.fold_burn(&burn_id, &env_dest, &bk, &bn, &bv, bi, &bp, &bnew).expect("burn-set fold");
                }
            }
        }
    }

    /// The mint witnesses for these burns against the CURRENT mirror (call after the relay batch that folded the burns).
    pub fn mint_witnesses(&self, reqs: &[BurnRequest]) -> Vec<MintWitness> {
        let cb = self.chain_binding;
        reqs.iter()
            .map(|r| {
                let src_leaf = match r.bound {
                    1 => btc_note_leaf_bound(&r.asset, &r.cx, &r.cy, &r.auth_key, &cb),
                    _ => btc_note_leaf(&r.asset, &r.cx, &r.cy, &r.auth_key),
                };
                let note_index = self.notes.levels[0].iter().position(|l| *l == src_leaf).expect("burned note is in the note tree") as u64;
                let burn_id = bridge_burn_id(BURN_SOURCE_REFLECTED, &r.spent_txid, r.spent_vout, &src_leaf, &cb);
                let (burn_index, burn_next, _v) = self.burns.membership(&burn_id).expect("the burn was folded");
                MintWitness {
                    spent_txid: r.spent_txid, spent_vout: r.spent_vout, asset: r.asset, cx: r.cx, cy: r.cy, auth_key: r.auth_key,
                    bound: r.bound, target: cb, total_units: r.total_units, blinding: r.blinding, units_out: r.units_out, inner: r.inner,
                    memo: r.memo.clone(),
                    fee_to: r.fee_to,
                    note_index,
                    note_path: self.notes.path(note_index),
                    burn_next,
                    burn_index,
                    burn_path: self.burns.path(burn_index),
                }
            })
            .collect()
    }

    /// The mint guest's stream for these burns, against the roots the relay last committed.
    pub fn assemble_mints(&self, w: &mut StreamWriter, reqs: &[BurnRequest]) -> Vec<MintWitness> {
        assert!(self.state.cursor.is_none(), "mints are proved against the roots of a state between blocks");
        let ws = self.mint_witnesses(reqs);
        write_mint_stream(w, self.gate_chain_id, &self.gate_address, &self.state.burn_root, &self.state.pool_root, &ws);
        ws
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::{compute_merkle_root_checked, double_sha256};
    use crate::gate_mint::{encode_mint_pv, gate_dest_commitment, memo_hash, run_mint};
    use crate::gate_relay::run_relay;
    use crate::gate_stream::{Item, StreamReader};
    use crate::{nullifier, pedersen_commit_xy, UtxoAccumulator};

    const GATE: [u8; 20] = [0x5e; 20];
    const CHAIN: u64 = 1;
    /// Header time of every test block unless a test says otherwise, and the time of a log entry older than all of them.
    const T0: u32 = 1_700_000_000;
    const EARLIER: u64 = T0 as u64 - 3600;
    const ASSET: [u8; 32] = [0x11; 32];
    /// The x-only public key of the secret `[0x44; 32]` (`AUTH_SEED`): a note homed at `AUTH` can be burned only by a
    /// signature from that secret.
    const AUTH_SEED: [u8; 32] = [0x44; 32];
    const AUTH: [u8; 32] = [
        0x2c, 0x0b, 0x7c, 0xf9, 0x53, 0x24, 0xa0, 0x7d, 0x05, 0x39, 0x8b, 0x24, 0x01, 0x74, 0xdc, 0x0c, 0x2b, 0xe4, 0x44, 0xd9, 0x6b,
        0x15, 0x9a, 0xa6, 0xc7, 0xf7, 0xb1, 0xe6, 0x68, 0x68, 0x09, 0x91,
    ];
    const UNITS: u64 = 1000;
    /// The discovery memo the burners in these scenarios pin (a recipient's ciphertext; only its hash enters the proofs).
    const PINNED_MEMO: [u8; 1152] = [0x5a; 1152];
    /// The fee recipient the burners in these scenarios name.
    const FEE_TO: [u8; 20] = [0xfe; 20];

    fn varint(n: usize) -> Vec<u8> {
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
    fn tx(inputs: &[([u8; 32], u32)], outputs: &[(u64, Vec<u8>)], payload: Option<&[u8]>) -> Vec<u8> {
        tx_keyed(inputs, outputs, payload, &[0u8; 32])
    }

    /// [`tx`] with the x-only key the first input's envelope script commits to (`<key> OP_CHECKSIG OP_FALSE OP_IF ...`),
    /// i.e. the key that must have signed that input for the tx to be valid on Bitcoin.
    fn tx_keyed(inputs: &[([u8; 32], u32)], outputs: &[(u64, Vec<u8>)], payload: Option<&[u8]>, script_key: &[u8; 32]) -> Vec<u8> {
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
                    script.extend_from_slice(script_key);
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

    fn p2tr(key: &[u8; 32]) -> Vec<u8> {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(key);
        s
    }

    /// A SegWit coinbase committing the BIP141 witness root of `others` (the non-coinbase txs, in order).
    fn coinbase(height: u8, others: &[Vec<u8>]) -> Vec<u8> {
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

    /// Mines a block at easy difficulty over `others`, linking to `prev` (a hash).
    fn block(prev: [u8; 32], height: u8, others: Vec<Vec<u8>>) -> (Block, [u8; 32]) {
        block_at(prev, height, T0, others)
    }

    /// `time` is in admission terms: the header is stamped ADMIT_MARGIN later, so a window of such blocks has cutoff `time`.
    fn block_at(prev: [u8; 32], height: u8, time: u32, others: Vec<Vec<u8>>) -> (Block, [u8; 32]) {
        let mut txs = vec![coinbase(height, &others)];
        txs.extend(others);
        let txids: Vec<[u8; 32]> = txs.iter().map(|t| bitcoin::compute_txid(t).unwrap()).collect();
        let merkle = compute_merkle_root_checked(&txids).unwrap();
        let mut h = [0u8; 80];
        h[0..4].copy_from_slice(&1u32.to_le_bytes());
        h[4..36].copy_from_slice(&prev);
        h[36..68].copy_from_slice(&merkle);
        h[68..72].copy_from_slice(&(time + crate::gate_scan::ADMIT_MARGIN as u32).to_le_bytes());
        h[72..76].copy_from_slice(&0x1f7fffffu32.to_le_bytes());
        for nonce in 0u32..5_000_000 {
            h[76..80].copy_from_slice(&nonce.to_le_bytes());
            if bitcoin::verify_header_chain(&[&h[..]]).is_some() {
                return (Block { header: h.to_vec(), txs }, double_sha256(&h));
            }
        }
        panic!("no PoW nonce");
    }

    fn mint_env(claim: &[u8; 32], cx: &[u8; 32], cy: &[u8; 32], units: u64) -> Vec<u8> {
        let mut e = vec![0x6F];
        e.extend_from_slice(&ASSET);
        e.extend_from_slice(claim);
        e.extend_from_slice(cx);
        e.extend_from_slice(cy);
        e.extend_from_slice(&[0u8; 32]);
        e.extend_from_slice(&units.to_be_bytes());
        e
    }

    /// The 161-byte body of a 0x2B burn envelope (everything the owner signs).
    fn burn_body(asset: &[u8; 32], nu: &[u8; 32], dest: &[u8; 32], target: &[u8; 32]) -> Vec<u8> {
        let mut e = vec![0x2B];
        e.extend_from_slice(asset);
        e.extend_from_slice(&[0x99; 32]); // bitcoinPoolRoot field (not consumed by the fold)
        e.extend_from_slice(nu);
        e.extend_from_slice(dest);
        e.extend_from_slice(target);
        e
    }

    /// A 225-byte burn envelope: `body`, then a BIP-340 signature by `signer_seed`'s key over the burn of outpoint
    /// `(txid, vout)` on the deployment `msg_cb`.
    fn sign_burn(body: &[u8], msg_cb: &[u8; 32], txid: &[u8; 32], vout: u32, signer_seed: &[u8; 32]) -> Vec<u8> {
        let msg = crate::burn_auth_message(msg_cb, body, txid, vout);
        let (_px, sig) = crate::test_bip340_sign(signer_seed, &[0x07; 32], &msg);
        let mut e = body.to_vec();
        e.extend_from_slice(&sig);
        e
    }

    /// The note's owner burns outpoint `(txid, 0)`: signed with `AUTH_SEED`, for the deployment `target`.
    fn burn_env(nu: &[u8; 32], dest: &[u8; 32], target: &[u8; 32], txid: &[u8; 32]) -> Vec<u8> {
        sign_burn(&burn_body(&ASSET, nu, dest, target), target, txid, 0, &AUTH_SEED)
    }

    struct Scenario {
        asm: GateAssembler,
        claim: [u8; 32],
        cx: [u8; 32],
        cy: [u8; 32],
        mint_txid: [u8; 32],
        tip: [u8; 32],
        relay_streams: Vec<(Vec<Item>, Vec<u8>)>,
    }

    fn replay_relay(items: Vec<Item>, expect_pv: &[u8]) {
        let mut r = StreamReader::new(items);
        let got = run_relay(&mut r);
        r.finish();
        assert_eq!(got, expect_pv, "the guest's committed ReflectionPV equals the assembler's prediction");
    }

    /// An assembler resumed at height 100 with the median-time-past window already full of `T0`.
    fn fresh() -> GateAssembler {
        let mut asm = GateAssembler::new(CHAIN, GATE, 100);
        asm.state.block_times = [T0 + crate::gate_scan::ADMIT_MARGIN as u32; 11];
        asm.state.cutoff = T0 as u64;
        asm
    }

    fn entry_at(claim: [u8; 32], time: u64) -> CrossOutEntry {
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        CrossOutEntry { claim_id: claim, dest_commitment: btc_note_leaf(&ASSET, &cx, &cy, &AUTH), bridge_id: ASSET, units: UNITS, time }
    }

    /// Cycle 1: an Ethereum cross-out (in the gate's log) is minted on Bitcoin by a 0x6F tx.
    fn minted() -> Scenario {
        let mut asm = fresh();
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        let claim = [0x77u8; 32];
        asm.record_crossout(entry_at(claim, EARLIER));
        let mint_tx = tx(&[([0x01; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&claim, &cx, &cy, UNITS)));
        let mint_txid = bitcoin::compute_txid(&mint_tx).unwrap();
        let (b101, tip) = block([0xaa; 32], 101, vec![mint_tx]);
        let mut w = StreamWriter::new();
        let pv = asm.assemble_relay(&mut w, 101, &[b101]);
        replay_relay(w.items.clone(), &pv);
        Scenario { asm, claim, cx, cy, mint_txid, tip, relay_streams: vec![(w.items, pv)] }
    }

    #[test]
    fn a_crossout_mint_folds_and_the_stream_replays_to_the_predicted_values() {
        let sc = minted();
        assert_eq!(sc.asm.state.note_count, 1, "the cross-out minted exactly one note");
        assert_eq!(sc.asm.state.live.len(), 1);
        assert_eq!(sc.asm.state.crossouts_folded(), 1);
        assert_eq!(sc.asm.state.height, 101);
        // mirror invariant: the assembler's accumulators agree with the guest-fold state
        assert_eq!(sc.asm.notes.root(), sc.asm.state.pool_root);
        assert_eq!(sc.asm.consumed.root(), sc.asm.state.consumed_crossout_root);
    }

    #[test]
    fn the_whole_round_trip_cross_out_burn_then_mint_replays_end_to_end() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let inner = [0x2au8; 32];
        let units_out = 900u64;
        // The holder burns the minted note (an input spending its outpoint, a 0x2B envelope pinning inner + unitsOut).
        let src_leaf = btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH);
        let nu = nullifier(&src_leaf);
        let burn_tx = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&nu, &gate_dest_commitment(&inner, units_out, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &sc.mint_txid)));
        let burn_txid = bitcoin::compute_txid(&burn_tx).unwrap();
        let (b102, _tip2) = block(sc.tip, 102, vec![burn_tx]);
        let mut w2 = StreamWriter::new();
        let pv2 = sc.asm.assemble_relay(&mut w2, 102, &[b102]);
        replay_relay(w2.items.clone(), &pv2);
        assert_eq!(sc.asm.state.live.len(), 0, "the burned note is retired");
        assert_eq!(sc.asm.state.spent_count, 2, "its nullifier is in the spent set");
        assert_eq!(sc.asm.state.burn_count, 2, "and the burn is recorded");
        assert_eq!(sc.asm.burns.root(), sc.asm.state.burn_root);
        assert_eq!(sc.asm.spent.root(), sc.asm.state.spent_root);

        // The mint proof for that burn, against the roots the relay just committed.
        let req = BurnRequest {
            spent_txid: sc.mint_txid, spent_vout: 0, asset: ASSET, cx: sc.cx, cy: sc.cy, auth_key: AUTH, bound: 0,
            total_units: UNITS, blinding: [0u8; 32], units_out, inner, memo: PINNED_MEMO.to_vec(), fee_to: FEE_TO,
        };
        let mut w3 = StreamWriter::new();
        let ws = sc.asm.assemble_mints(&mut w3, &[req]);
        let mut r = StreamReader::new(w3.items);
        let mint_pv = run_mint(&mut r);
        r.finish();
        let burn_id = bridge_burn_id(BURN_SOURCE_REFLECTED, &sc.mint_txid, 0, &src_leaf, &cb);
        let minted = crate::gate_mint::Minted { bridge_id: ASSET, burn_id, units_out, fee: UNITS - units_out, inner, memo_hash: memo_hash(&PINNED_MEMO), fee_to: FEE_TO };
        assert_eq!(mint_pv, encode_mint_pv(&cb, &sc.asm.state.burn_root, &sc.asm.state.pool_root, &[minted]));
        assert_eq!(ws.len(), 1);
        // the mint PV's roots are the relay PV's committed roots (what the gate cross-checks on-chain)
        assert_eq!(&pv2[6 * 32..7 * 32], &sc.asm.state.pool_root, "ReflectionPV.bitcoinPoolRoot");
        assert_eq!(&pv2[7 * 32..8 * 32], &sc.asm.state.burn_root, "ReflectionPV.bitcoinBurnRoot");
        let _ = burn_txid;
        // emitted for the Foundry cross-check: REAL guest outputs of this scenario (generated, never hand-copied)
        if let Ok(dir) = std::env::var("EMIT_GATE_PV_DIR") {
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            std::fs::write(format!("{dir}/relay-pv.hex"), hex(&pv2)).unwrap();
            std::fs::write(format!("{dir}/mint-pv-roundtrip.hex"), hex(&mint_pv)).unwrap();
        }
    }

    #[test]
    fn the_duplicate_witness_forms_satisfy_the_checks_the_guest_asserts() {
        use crate::{imt_membership, utxo_membership};
        let mut spent = ImtAccumulator::new();
        spent.insert(&[0x40; 32]);
        let (v, n, i, p, np) = imt_insert_or_dup(&spent, &[0x40; 32]);
        assert_eq!(v, [0x40; 32], "a present key is reported as the duplicate form (low_value == key)");
        assert!(imt_membership(&spent.root(), &[0x40; 32], &n, i, &p), "and proves membership against the root");
        assert_eq!(np, zero_path());
        let (v2, ..) = imt_insert_or_dup(&spent, &[0x41; 32]);
        assert_ne!(v2, [0x41; 32], "an absent key is a straddling insert");
        let mut burns = HostSet::new(true);
        burns.insert(&[0x50; 32], &[0xde; 32]);
        let (k, next, value, idx, path, _np) = burns.insert(&[0x50; 32], &[0xde; 32]);
        assert_eq!(k, [0x50; 32]);
        assert!(utxo_membership(&burns.root(), &[0x50; 32], &next, &value, idx, &path));
        assert_eq!(value, [0xde; 32]);
    }

    // ── The gate's cross-out log and the block cutoff. ──

    fn word_of(pv: &[u8], i: usize) -> [u8; 32] {
        pv[i * 32..(i + 1) * 32].try_into().unwrap()
    }
    fn u64_of(pv: &[u8], i: usize) -> u64 {
        assert_eq!(&word_of(pv, i)[..24], &[0u8; 24]);
        u64::from_be_bytes(word_of(pv, i)[24..].try_into().unwrap())
    }

    fn refused_with(items: Vec<Item>, why: &str) {
        let e = std::panic::catch_unwind(move || {
            run_relay(&mut StreamReader::new(items));
        })
        .expect_err("the guest must abort");
        let msg = e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned()).unwrap_or_default();
        assert!(msg.contains(why), "aborted with {msg:?}, expected {why:?}");
    }

    const CLAIM_A: [u8; 32] = [0x77; 32];
    const CLAIM_B: [u8; 32] = [0x78; 32];

    fn mint_of(claim: &[u8; 32], funding: u8) -> Vec<u8> {
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        tx(&[([funding; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(claim, &cx, &cy, UNITS)))
    }

    fn one_batch(asm: &mut GateAssembler, height: u64, blocks: &[Block]) -> Vec<u8> {
        let mut w = StreamWriter::new();
        let pv = asm.assemble_relay(&mut w, height, blocks);
        replay_relay(w.items, &pv);
        pv
    }

    #[test]
    fn the_last_three_words_are_the_log_position_and_the_cutoff() {
        let sc = minted();
        let pv = &sc.relay_streams[0].1;
        assert_eq!(pv.len(), 11 * 32);
        assert_eq!(u64_of(pv, 8), 1);
        let e = entry_at(CLAIM_A, EARLIER);
        assert_eq!(word_of(pv, 9), crate::gate_scan::crossout_log_hash(&sc.asm.chain_binding, &[0; 32], &e));
        assert_eq!(u64_of(pv, 10), T0 as u64);
        assert_eq!(&pv[6 * 32..7 * 32], &sc.asm.state.pool_root);
        assert_eq!(&pv[7 * 32..8 * 32], &sc.asm.state.burn_root);
    }

    /// Admission is by the block's median time past less the margin: the same mint before that reaches the entry's time folds nothing and
    /// is not consumed; broadcast again in a block where it has, it folds.
    #[test]
    fn a_mint_folds_from_the_first_block_whose_median_time_past_reaches_its_entry() {
        let mut asm = fresh();
        let entry_time = T0 as u64 + 600;
        asm.record_crossout(entry_at(CLAIM_A, entry_time));
        let mut tip = [0xaa; 32];
        let mut height = 101u64;
        let mut push = |asm: &mut GateAssembler, time: u32, txs: Vec<Vec<u8>>| {
            let (b, h) = block_at(tip, height as u8, time, txs);
            one_batch(asm, height, &[b]);
            tip = h;
            height += 1;
        };
        // the block's own time is past the entry's, but the median of the last eleven is not
        push(&mut asm, T0 + 900, vec![mint_of(&CLAIM_A, 0x02)]);
        assert_eq!((asm.state.note_count, asm.state.crossouts_folded(), asm.state.crossout_count), (0, 0, 0));
        for _ in 0..4 {
            push(&mut asm, T0 + 900, vec![]);
        }
        assert_eq!(asm.state.cutoff, T0 as u64);
        push(&mut asm, T0 + 900, vec![mint_of(&CLAIM_A, 0x03)]);
        assert_eq!(asm.state.cutoff, T0 as u64 + 900, "six of the eleven are now past it");
        assert_eq!((asm.state.note_count, asm.state.crossouts_folded(), asm.state.crossout_count), (1, 1, 1));
    }

    #[test]
    fn the_cutoff_is_inclusive() {
        for (time, folded) in [(T0 as u64, 1u64), (T0 as u64 + 1, 0)] {
            let mut asm = fresh();
            asm.record_crossout(entry_at(CLAIM_A, time));
            let (b, _) = block([0xaa; 32], 101, vec![mint_of(&CLAIM_A, 0x02)]);
            one_batch(&mut asm, 101, &[b]);
            assert_eq!(asm.state.crossouts_folded(), folded);
        }
    }

    /// Taking more of the log in than a batch needs changes nothing about what its blocks do.
    #[test]
    fn what_a_block_does_does_not_depend_on_how_much_of_the_log_was_taken_in() {
        let run = |upto: u64| {
            let mut asm = fresh();
            asm.record_crossout(entry_at(CLAIM_A, EARLIER));
            asm.record_crossout(entry_at(CLAIM_B, T0 as u64 + 5000));
            let (b, _) = block([0xaa; 32], 101, vec![mint_of(&CLAIM_A, 0x02), mint_of(&CLAIM_B, 0x03)]);
            let mut w = StreamWriter::new();
            let pv = asm.assemble_relay_through(&mut w, upto, 101, &[b]);
            replay_relay(w.items, &pv);
            let live = asm.state.live.root();
            (u64_of(&pv, 8), word_of(&pv, 6), word_of(&pv, 7), asm.state.consumed_crossout_root, live)
        };
        let (exact, more) = (run(1), run(2));
        assert_eq!((exact.0, more.0), (1, 2));
        assert_eq!((exact.1, exact.2, exact.3, exact.4), (more.1, more.2, more.3, more.4));
    }

    /// The same blocks split into batches differently end in the same state.
    #[test]
    fn what_a_block_does_does_not_depend_on_how_blocks_are_batched() {
        let build = || {
            let mut asm = fresh();
            asm.record_crossout(entry_at(CLAIM_A, T0 as u64 + 600));
            let mut blocks = Vec::new();
            let mut tip = [0xaa; 32];
            for i in 0..14u8 {
                let txs = if i == 2 || i == 9 { vec![mint_of(&CLAIM_A, 0x10 + i)] } else { vec![] };
                let (b, h) = block_at(tip, 101 + i, T0 + 900, txs);
                blocks.push(b);
                tip = h;
            }
            (asm, blocks)
        };
        let (mut one, blocks) = build();
        one_batch(&mut one, 101, &blocks);
        let (mut many, blocks) = build();
        for (i, b) in blocks.iter().enumerate() {
            one_batch(&mut many, 101 + i as u64, std::slice::from_ref(b));
        }
        assert_eq!(one.state.crossouts_folded(), 1);
        assert_eq!(one.state.digest(), many.state.digest());
    }

    /// Public values from a batch that took in fewer entries than its cutoff covers name a shorter log position, which is
    /// what the gate's completeness check reads.
    #[test]
    fn a_shorter_log_position_is_visible_in_the_public_values() {
        let mut asm = fresh();
        asm.record_crossout(entry_at(CLAIM_A, EARLIER));
        let (b, _) = block([0xaa; 32], 101, vec![mint_of(&CLAIM_A, 0x02)]);
        let mut w = StreamWriter::new();
        let pv = asm.assemble_relay_through(&mut w, 0, 101, &[b]);
        replay_relay(w.items, &pv);
        assert_eq!((u64_of(&pv, 8), word_of(&pv, 9), u64_of(&pv, 10)), (0, [0u8; 32], T0 as u64));
    }

    /// Index of the entry count in a stream whose resume state holds no live notes: 2 head items, then the state.
    const ENTRIES_AT: usize = 2 + 4 + 2 + 3 + 4 + 11 + 1 + 2 + 1;

    #[test]
    fn a_changed_entry_field_changes_the_committed_hash_or_aborts() {
        let mut asm = fresh();
        asm.record_crossout(entry_at(CLAIM_A, EARLIER));
        let (b, _) = block([0xaa; 32], 101, vec![]);
        let mut w = StreamWriter::new();
        let good = asm.assemble_relay(&mut w, 101, &[b]);
        assert_eq!(w.items[ENTRIES_AT], Item::U32(1));
        // time is not part of the set key, so the insert witness still verifies: only the committed hash moves
        let mut items = w.items.clone();
        assert_eq!(items[ENTRIES_AT + 5], Item::U64(EARLIER));
        items[ENTRIES_AT + 5] = Item::U64(EARLIER - 1);
        let got = run_relay(&mut StreamReader::new(items));
        assert_eq!(u64_of(&got, 8), 1);
        assert_ne!(word_of(&got, 9), word_of(&good, 9));
        assert_ne!(word_of(&got, 2), word_of(&good, 2));
    }

    #[test]
    fn a_false_presence_claim_aborts_in_both_directions() {
        for recorded in [false, true] {
            let mut asm = fresh();
            if recorded {
                asm.record_crossout(entry_at(CLAIM_A, EARLIER));
            }
            let (b, _) = block([0xaa; 32], 101, vec![mint_of(&CLAIM_A, 0x02)]);
            let mut w = StreamWriter::new();
            asm.assemble_relay(&mut w, 101, &[b]);
            let mut items = w.items;
            let at = items.iter().rposition(|i| matches!(i, Item::U32(_))).expect("is_member");
            assert_eq!(items[at], Item::U32(recorded as u32));
            items[at] = Item::U32(!recorded as u32);
            refused_with(items, "presence claim is false");
        }
    }

    #[test]
    fn a_false_duplicate_claim_for_a_new_entry_aborts() {
        let mut asm = fresh();
        let e = entry_at(CLAIM_A, EARLIER);
        asm.record_crossout(e);
        let (b, _) = block([0xaa; 32], 101, vec![]);
        let mut w = StreamWriter::new();
        asm.assemble_relay(&mut w, 101, &[b]);
        let mut items = w.items;
        items[ENTRIES_AT + 6] = Item::Bytes(e.key().to_vec());
        refused_with(items, "claimed-duplicate entry is not a member");
    }

    /// A mint broadcast by someone else with the same envelope and the same output key mints the same note, to the same
    /// owner; one that homes it at another key, or states other units, matches no entry and consumes nothing.
    #[test]
    fn only_the_recorded_key_and_units_consume_a_claim() {
        let mut asm = fresh();
        asm.record_crossout(entry_at(CLAIM_A, EARLIER));
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        let (cx2, cy2) = pedersen_commit_xy(UNITS - 1, &[0u8; 32]);
        let other_key = tx(&[([0x02; 32], 0)], &[(546, p2tr(&[0x56; 32]))], Some(&mint_env(&CLAIM_A, &cx, &cy, UNITS)));
        let other_units = tx(&[([0x03; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&CLAIM_A, &cx2, &cy2, UNITS - 1)));
        let no_key = tx(&[([0x04; 32], 0)], &[(0, vec![0x6a, 0x01, 0x00])], Some(&mint_env(&CLAIM_A, &cx, &cy, UNITS)));
        let (b101, tip) = block([0xaa; 32], 101, vec![other_key, other_units, no_key]);
        one_batch(&mut asm, 101, &[b101]);
        assert_eq!((asm.state.note_count, asm.state.crossouts_folded()), (0, 0));

        let copied = mint_of(&CLAIM_A, 0x66);
        let copied_txid = bitcoin::compute_txid(&copied).unwrap();
        let (b102, _) = block(tip, 102, vec![copied, mint_of(&CLAIM_A, 0x05)]);
        one_batch(&mut asm, 102, &[b102]);
        assert_eq!((asm.state.note_count, asm.state.live.len(), asm.state.crossouts_folded()), (1, 1, 1));
        let (_, _, owner, _) = asm.state.live.get(&outpoint_key(&copied_txid, 0)).expect("the first one holds the note");
        assert_eq!(owner, AUTH);
    }

    /// A long stretch with no proofs: the log grew and Bitcoin moved on. Catch-up proceeds in ordinary batches, each taking
    /// in only the entries its own cutoff needs.
    #[test]
    fn a_backlog_is_taken_in_batch_by_batch() {
        let mut asm = fresh();
        let day = 86_400u32;
        let n = 6u8;
        for i in 0..n {
            asm.record_crossout(entry_at([0x80 + i; 32], T0 as u64 + 30 * day as u64 * i as u64 + 1));
        }
        let mut tip = [0xaa; 32];
        let mut height = 101u64;
        for i in 0..n {
            let time = T0 + 30 * day * i as u32 + 7200;
            let mut blocks = Vec::new();
            for j in 0..6u8 {
                let txs = if j == 5 { vec![mint_of(&[0x80 + i; 32], 0x20 + i)] } else { vec![] };
                let (b, h) = block_at(tip, height as u8 + j, time, txs);
                blocks.push(b);
                tip = h;
            }
            one_batch(&mut asm, height, &blocks);
            height += 6;
            assert_eq!(asm.state.crossout_count, i as u64 + 1);
            assert_eq!(asm.state.crossouts_folded(), i as u64 + 1);
        }
    }

    /// Units only move from the log into notes and from notes into the burn set, once each.
    #[test]
    fn units_are_conserved_from_entry_to_note_to_burn() {
        let mut sc = minted();
        let total: u64 = sc.asm.log.iter().map(|e| e.units).sum();
        assert_eq!(total, UNITS);
        let again = mint_of(&CLAIM_A, 0x09);
        let (b102, tip) = block(sc.tip, 102, vec![again]);
        one_batch(&mut sc.asm, 102, &[b102]);
        assert_eq!((sc.asm.state.note_count, sc.asm.state.live.len()), (1, 1), "one note per entry");
        let nu = nullifier(&btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH));
        let env = burn_env(&nu, &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &sc.asm.chain_binding, &sc.mint_txid);
        let burn = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&env));
        let (b103, _) = block(tip, 103, vec![burn]);
        one_batch(&mut sc.asm, 103, &[b103]);
        assert_eq!((sc.asm.state.live.len(), sc.asm.state.burn_count), (0, 2), "one burn record for the one note");
    }

    #[test]
    fn a_replayed_or_fake_mint_folds_nothing_and_still_replays() {
        let mut sc = minted();
        // a SECOND 0x6F for the same claim (replay) and a 0x6F for a claim the eth lane never recorded (fake)
        let replay_tx = tx(&[([0x02; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&sc.claim, &sc.cx, &sc.cy, UNITS)));
        let fake_tx = tx(&[([0x03; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&[0x88; 32], &sc.cx, &sc.cy, UNITS)));
        let (blk, _t) = block(sc.tip, 102, vec![replay_tx, fake_tx]);
        let mut w = StreamWriter::new();
        let before = (sc.asm.state.note_count, sc.asm.state.live.len());
        let pv = sc.asm.assemble_relay(&mut w, 102, &[blk]);
        replay_relay(w.items, &pv);
        assert_eq!((sc.asm.state.note_count, sc.asm.state.live.len()), before, "neither the replay nor the fake minted a note");
        assert_eq!(sc.asm.state.crossouts_folded(), 1);
    }

    /// What a 0x6F transaction makes the guest read, by how far its claim gets (`fold_envelope`). A claim the log does not
    /// hold reads the presence witness and nothing more. An entry already minted, an entry recorded to a key off the
    /// curve and an entry whose note is not units*H read the consumed set's leaf on top (four items) and stop. Only a
    /// fresh entry with a good note reads the two append paths as well. Every stream replays to the end.
    #[test]
    fn a_cross_out_claim_reads_only_the_witness_its_own_step_needs() {
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        let (wx, wy) = pedersen_commit_xy(UNITS - 1, &[0u8; 32]);
        let off_curve = [0x61u8; 32];
        assert!(!crate::xonly_key_valid(&off_curve));
        let claim_c = [0x79u8; 32];
        // the log: A is good; B was recorded to a key off the curve; C was recorded with a note that is not units*H
        let run = |txs: Vec<Vec<u8>>| {
            let mut asm = fresh();
            asm.record_crossout(entry_at(CLAIM_A, EARLIER));
            asm.record_crossout(CrossOutEntry {
                claim_id: CLAIM_B, dest_commitment: btc_note_leaf(&ASSET, &cx, &cy, &off_curve), bridge_id: ASSET, units: UNITS, time: EARLIER,
            });
            asm.record_crossout(CrossOutEntry {
                claim_id: claim_c, dest_commitment: btc_note_leaf(&ASSET, &wx, &wy, &AUTH), bridge_id: ASSET, units: UNITS, time: EARLIER,
            });
            let (blk, _) = block([0xaa; 32], 101, txs);
            let mut w = StreamWriter::new();
            let pv = asm.assemble_relay(&mut w, 101, &[blk]);
            let items = w.items.len();
            replay_relay(w.items, &pv);
            (items, asm.state.note_count, asm.state.crossouts_folded())
        };
        let fake = |funding: u8| tx(&[([funding; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&[0x88; 32], &cx, &cy, UNITS)));
        let bad_key = tx(&[([0x07; 32], 0)], &[(546, p2tr(&off_curve))], Some(&mint_env(&CLAIM_B, &cx, &cy, UNITS)));
        let bad_note = tx(&[([0x08; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&claim_c, &wx, &wy, UNITS)));

        let (fake_items, n, folded) = run(vec![fake(0x03)]);
        assert_eq!((n, folded), (0, 0));
        let (good_items, n, folded) = run(vec![mint_of(&CLAIM_A, 0x05)]);
        assert_eq!((n, folded), (1, 1));
        assert_eq!(good_items - fake_items, 6, "a fresh, good claim: the consumed set's leaf (4 items) and two append paths");
        for (name, t) in [("key off the curve", bad_key), ("note is not units*H", bad_note)] {
            let (items, n, folded) = run(vec![t]);
            assert_eq!((n, folded), (0, 0), "{name}: nothing minted, the claim is not consumed");
            assert_eq!(items - fake_items, 4, "{name}: the consumed set's leaf and no append path");
        }
        let (with_fake, _, _) = run(vec![mint_of(&CLAIM_A, 0x05), fake(0x06)]);
        let (with_replay, n, folded) = run(vec![mint_of(&CLAIM_A, 0x05), mint_of(&CLAIM_A, 0x06)]);
        assert_eq!((n, folded), (1, 1), "the second mint of a claim folds nothing");
        assert_eq!(with_replay - with_fake, 4, "a replay: the consumed set's leaf and no append path");
    }

    #[test]
    fn a_plain_spend_of_a_pool_note_retires_it() {
        let mut sc = minted();
        let spend = tx(&[(sc.mint_txid, 0)], &[(546, p2tr(&[0x66; 32]))], None); // no envelope at all
        let (blk, _t) = block(sc.tip, 102, vec![spend]);
        let mut w = StreamWriter::new();
        let pv = sc.asm.assemble_relay(&mut w, 102, &[blk]);
        replay_relay(w.items, &pv);
        assert_eq!(sc.asm.state.live.len(), 0, "an ordinary Bitcoin spend still retires the tracked note (fail-closed)");
        assert_eq!(sc.asm.state.spent_count, 2);
        assert_eq!(sc.asm.state.burn_count, 1, "and it recorded no burn");
    }

    #[test]
    fn the_mint_is_refused_for_a_burn_that_pinned_other_units_or_a_note_it_does_not_own() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let src_leaf = btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH);
        let burn_tx = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&nullifier(&src_leaf), &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &sc.mint_txid)));
        let (b102, _t) = block(sc.tip, 102, vec![burn_tx]);
        sc.asm.assemble_relay(&mut StreamWriter::new(), 102, &[b102]);
        let good = BurnRequest {
            spent_txid: sc.mint_txid, spent_vout: 0, asset: ASSET, cx: sc.cx, cy: sc.cy, auth_key: AUTH, bound: 0,
            total_units: UNITS, blinding: [0u8; 32], units_out: 900, inner: [0x2a; 32], memo: PINNED_MEMO.to_vec(), fee_to: FEE_TO,
        };
        for (name, bad) in [
            ("other units than pinned", BurnRequest { units_out: 901, ..good.clone() }),
            ("other inner than pinned", BurnRequest { inner: [0x2b; 32], ..good.clone() }),
            ("memo stripped (empty) though one was pinned", BurnRequest { memo: Vec::new(), ..good.clone() }),
            ("memo swapped for another", BurnRequest { memo: vec![0x5b; 1152], ..good.clone() }),
            ("fee recipient swapped for the submitter", BurnRequest { fee_to: [0x01; 20], ..good.clone() }),
            ("fee recipient opened to anyone", BurnRequest { fee_to: [0u8; 20], ..good.clone() }),
            ("wrong blinding (cannot open)", BurnRequest { blinding: [0x01; 32], ..good.clone() }),
        ] {
            let mut w = StreamWriter::new();
            sc.asm.assemble_mints(&mut w, &[bad]);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_mint(&mut StreamReader::new(w.items))));
            assert!(r.is_err(), "{name}: the mint guest must refuse");
        }
    }

    #[test]
    #[should_panic(expected = "guest wanted")]
    fn a_stream_with_an_item_of_the_wrong_type_is_caught_at_that_item() {
        let sc = minted();
        let (mut items, pv) = sc.relay_streams[0].clone();
        // item 0 chain id (u64), 1 gate address, 2 pool_root (r32), 3 note_count (a u64): make that one a u32
        assert!(matches!(items[3], Item::U64(_)));
        items[3] = Item::U32(0);
        replay_relay(items, &pv);
    }

    #[test]
    #[should_panic(expected = "underrun")]
    fn a_truncated_stream_is_caught() {
        let sc = minted();
        let (mut items, pv) = sc.relay_streams[0].clone();
        items.truncate(items.len() - 1);
        replay_relay(items, &pv);
    }

    #[test]
    #[should_panic(expected = "unread")]
    fn a_stream_with_a_trailing_item_is_caught() {
        let sc = minted();
        let (mut items, pv) = sc.relay_streams[0].clone();
        items.push(Item::U8(0));
        replay_relay(items, &pv);
    }

    #[test]
    #[should_panic(expected = "not the complete block")]
    fn a_block_with_a_tx_dropped_is_refused() {
        let sc = minted();
        let (mut items, pv) = sc.relay_streams[0].clone();
        // find the n_tx item (U32(2): coinbase + the mint) and claim only the coinbase, dropping the mint tx from the block
        let i = items.iter().position(|it| *it == Item::U32(2)).expect("n_tx");
        items[i] = Item::U32(1);
        items.remove(i + 2); // the dropped tx's bytes
        replay_relay(items, &pv);
    }

    fn tampered(f: impl FnOnce(&mut Vec<Item>)) -> (Vec<Item>, Vec<u8>) {
        let sc = minted();
        let (mut items, pv) = sc.relay_streams[0].clone();
        f(&mut items);
        (items, pv)
    }

    #[test]
    #[should_panic(expected = "reflection must append exactly")]
    fn a_batch_that_does_not_start_right_after_the_last_reflected_block_is_refused() {
        let (items, pv) = tampered(|it| {
            let i = it.iter().position(|x| *x == Item::U64(101)).expect("anchor height");
            it[i] = Item::U64(102);
        });
        replay_relay(items, &pv);
    }

    #[test]
    #[should_panic(expected = "invalid Bitcoin header chain")]
    fn a_header_without_proof_of_work_is_refused() {
        let (items, pv) = tampered(|it| {
            let i = it.iter().position(|x| matches!(x, Item::Bytes(b) if b.len() == 80)).expect("header");
            if let Item::Bytes(h) = &mut it[i] {
                h[72..76].copy_from_slice(&0x1d00ffffu32.to_le_bytes()); // mainnet-genesis difficulty: the mined nonce no longer meets it
            }
        });
        replay_relay(items, &pv);
    }

    #[test]
    #[should_panic(expected = "witness commitment mismatch")]
    fn a_block_whose_witnesses_were_swapped_is_refused() {
        let (items, pv) = tampered(|it| {
            let i = it
                .iter()
                .position(|x| matches!(x, Item::Bytes(b) if b.windows(5).any(|w| w == b"TACIT")))
                .expect("the envelope tx");
            if let Item::Bytes(t) = &mut it[i] {
                let n = t.len();
                t[n - 6] ^= 1; // a witness byte (the last control-block byte): the txid is unchanged, the wtxid is not
            }
        });
        replay_relay(items, &pv);
    }

    #[test]
    fn a_wrong_resume_state_cannot_be_proved() {
        // The handed pool_root is not the genesis one: the note-append witness no longer verifies against it, so the guest
        // aborts mid-fold and NO proof exists. (Had it folded nothing it would commit a priorDigest the gate rejects.)
        let sc = minted();
        let (mut items, _pv) = sc.relay_streams[0].clone();
        items[2] = Item::Bytes(vec![0xee; 32]);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_relay(&mut StreamReader::new(items))));
        assert!(r.is_err());
    }

    /// Two cross-outs mint byte-identical notes (same asset, commitment and key) at different outpoints, so they share a
    /// nullifier; one tx then spends both. Returns the spend cycle's stream, its predicted PV and the shared note's parts.
    fn shared_nullifier_scenario() -> (Vec<Item>, Vec<u8>, [u8; 32], [u8; 32]) {
        let mut asm = fresh();
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        let dest = btc_note_leaf(&ASSET, &cx, &cy, &AUTH);
        for claim in [[0x71u8; 32], [0x72u8; 32]] {
            asm.record_crossout(entry_at(claim, EARLIER));
        }
        let m1 = tx(&[([0x01; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&[0x71; 32], &cx, &cy, UNITS)));
        let m2 = tx(&[([0x02; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&[0x72; 32], &cx, &cy, UNITS)));
        let (t1, t2) = (bitcoin::compute_txid(&m1).unwrap(), bitcoin::compute_txid(&m2).unwrap());
        let (b101, tip) = block([0xaa; 32], 101, vec![m1, m2]);
        let mut w = StreamWriter::new();
        let pv = asm.assemble_relay(&mut w, 101, &[b101]);
        replay_relay(w.items, &pv);
        assert_eq!(asm.state.live.len(), 2);
        let both = tx(&[(t1, 0), (t2, 0)], &[(546, p2tr(&[0x66; 32]))], None);
        let (b102, _t) = block(tip, 102, vec![both]);
        let mut w2 = StreamWriter::new();
        let pv2 = asm.assemble_relay(&mut w2, 102, &[b102]);
        assert_eq!(asm.state.live.len(), 0);
        assert_eq!(asm.state.spent_count, 2, "the shared nullifier entered the spent set exactly once");
        (w2.items, pv2, cx, nullifier(&dest))
    }

    #[test]
    fn two_notes_sharing_a_nullifier_spent_together_use_the_duplicate_form_and_replay() {
        let (items, pv2, _cx, _nu) = shared_nullifier_scenario();
        // (cycle 1 replayed inside the scenario; the second cycle resumes from the state its stream carries)
        let mut asm_state_check = StreamReader::new(items);
        let got = run_relay(&mut asm_state_check);
        asm_state_check.finish();
        assert_eq!(got, pv2);
    }

    #[test]
    #[should_panic(expected = "claimed-duplicate nu is not a member")]
    fn a_false_duplicate_claim_for_a_fresh_nullifier_aborts_the_proof() {
        // A prover that says "this nullifier is already spent" for a FIRST spend would silently drop it from the spent set.
        let (mut items, _pv, cx, nu) = shared_nullifier_scenario();
        let i = items.iter().position(|x| *x == Item::Bytes(cx.to_vec())).expect("first opening");
        // each vin's opening (cx, cy) is followed by that spend's insert witness
        items[i + 2] = Item::Bytes(nu.to_vec()); // low_value := nu
        // the SECOND spend is the genuine duplicate; make the FIRST one lie by also keeping its tail: only the first claim matters
        run_relay(&mut StreamReader::new(items));
    }

    #[test]
    #[should_panic(expected = "claimed-duplicate burnId is not a member")]
    fn a_false_duplicate_claim_for_a_fresh_burn_aborts_the_proof() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let src_leaf = btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH);
        let burn_tx = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&nullifier(&src_leaf), &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &sc.mint_txid)));
        let (blk, _t) = block(sc.tip, 102, vec![burn_tx]);
        let mut w = StreamWriter::new();
        sc.asm.assemble_relay(&mut w, 102, &[blk]);
        let burn_id = bridge_burn_id(BURN_SOURCE_REFLECTED, &sc.mint_txid, 0, &src_leaf, &cb);
        let mut items = w.items;
        let i = items.iter().position(|x| *x == Item::Bytes(sc.cx.to_vec())).expect("the spend's opening");
        // opening (cx, cy), then the spent insert (sv, sn, si, path, new path), then the burn witness's first item
        assert!(matches!(items[i + 2 + 5], Item::Bytes(_)));
        items[i + 2 + 5] = Item::Bytes(burn_id.to_vec()); // low_key := burn_id, the duplicate claim
        run_relay(&mut StreamReader::new(items));
    }

    #[test]
    fn a_burn_envelope_naming_another_nullifier_folds_no_burn_but_the_spend_still_retires_the_note() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        // hostile but canonical: the 0x2B names a nullifier that is NOT the spent note's
        let burn_tx = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&[0x13; 32], &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &sc.mint_txid)));
        let (blk, _t) = block(sc.tip, 102, vec![burn_tx]);
        let mut w = StreamWriter::new();
        let pv = sc.asm.assemble_relay(&mut w, 102, &[blk]);
        replay_relay(w.items, &pv);
        assert_eq!(sc.asm.state.burn_count, 1, "no burn was recorded");
        assert_eq!(sc.asm.state.live.len(), 0, "but the spent note is retired regardless");
    }

    #[test]
    fn a_burn_envelope_naming_another_asset_folds_no_burn() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let nu = nullifier(&btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH));
        // declared asset differs from the note's, and the owner signed exactly that
        let body = burn_body(&[0x12; 32], &nu, &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb);
        let env = sign_burn(&body, &cb, &sc.mint_txid, 0, &AUTH_SEED);
        let burn_tx = tx(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&env));
        let (blk, _t) = block(sc.tip, 102, vec![burn_tx]);
        let mut w = StreamWriter::new();
        let pv = sc.asm.assemble_relay(&mut w, 102, &[blk]);
        replay_relay(w.items, &pv);
        assert_eq!(sc.asm.state.burn_count, 1, "a declared-asset mismatch is skipped, never aborted and never folded");
    }

    // ── 0x39 bound transfers, driven by the REAL conserving vector (kernel + BP+ range) the v1 fold tests use. ──

    fn bound_env(target: &[u8; 32], asset: &[u8; 32], sig: &[u8; 64], outs: &[[u8; 33]], rp: &[u8]) -> Vec<u8> {
        let mut e = vec![0x39];
        e.extend_from_slice(target);
        e.extend_from_slice(asset);
        e.extend_from_slice(sig);
        e.push(outs.len() as u8);
        for c in outs {
            e.extend_from_slice(c);
            e.extend_from_slice(&[0u8; 8]); // amount ciphertext (not read by the fold)
        }
        e.extend_from_slice(&(rp.len() as u16).to_le_bytes());
        e.extend_from_slice(rp);
        e
    }

    struct BoundWorld {
        asm: GateAssembler,
        asset: [u8; 32],
        /// The note inputs of the vector, in kernel order.
        notes: Vec<([u8; 32], u32)>,
        outs: Vec<[u8; 33]>,
        sig: [u8; 64],
        rp: Vec<u8>,
    }

    /// A gate whose live set already holds the two notes the `conserving_m2` vector spends (asset = the vector's), each
    /// bound-tagged and homed at `AUTH`, with their openings known to the assembler.
    fn bound_world() -> BoundWorld {
        bound_world_of("conserving_m2")
    }

    fn bound_world_of(name: &str) -> BoundWorld {
        let f: serde_json::Value = serde_json::from_str(include_str!("../../fixtures/cxfer_conservation_diff.json")).unwrap();
        let v = f["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str() == Some(name)).expect("vector");
        let unhex = |s: &str| hex_bytes(s);
        let asset: [u8; 32] = unhex(v["asset"].as_str().unwrap()).try_into().unwrap();
        let mut asm = fresh();
        let mut notes = Vec::new();
        for i in v["inputs"].as_array().unwrap() {
            let txid: [u8; 32] = unhex(i["txid"].as_str().unwrap()).try_into().unwrap();
            let vout = i["vout"].as_u64().unwrap() as u32;
            let c: [u8; 33] = unhex(i["commitment"].as_str().unwrap()).try_into().unwrap();
            let (cx, cy) = compressed_xy(&c).expect("on curve");
            let key = outpoint_key(&txid, vout);
            asm.state.live.insert(&key, (crate::commitment_hash(&cx, &cy), asset, AUTH, 1));
            asm.openings.insert(key, (cx, cy));
            notes.push((txid, vout));
        }
        let outs: Vec<[u8; 33]> = v["outsCompressed"].as_array().unwrap().iter().map(|c| unhex(c.as_str().unwrap()).try_into().unwrap()).collect();
        let sig: [u8; 64] = unhex(v["kernelSig"].as_str().unwrap()).try_into().unwrap();
        let rp = unhex(v["rangeProof"].as_str().unwrap());
        BoundWorld { asm, asset, notes, outs, sig, rp }
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        hex::decode(s.trim_start_matches("0x")).unwrap()
    }

    /// Replays a block holding `tx` through the assembler and the guest; returns the guest-state facts.
    fn run_bound_block(w: &mut BoundWorld, t: Vec<u8>) -> (u64, u64) {
        let (blk, _tip) = block([0xaa; 32], 101, vec![t]);
        let mut sw = StreamWriter::new();
        let pv = w.asm.assemble_relay(&mut sw, 101, &[blk]);
        replay_relay(sw.items, &pv);
        (w.asm.state.note_count, w.asm.state.live.len())
    }

    /// The x-only key each of the first `n` outputs is homed at (zero where an output is not P2TR).
    fn output_keys(outputs: &[(u64, Vec<u8>)], n: usize) -> Vec<[u8; 32]> {
        outputs.iter().take(n).map(|(_, spk)| if spk.len() == 34 && spk[0] == 0x51 { spk[2..34].try_into().unwrap() } else { [0u8; 32] }).collect()
    }

    /// The vector's envelope, then (when `signer` is given) one authorization signature per spent note by that seed's key over
    /// `bound_auth_message` for a transfer homing its outputs at `keys`.
    fn bound_env_signed(w: &BoundWorld, keys: &[[u8; 32]], signer: Option<&[u8; 32]>) -> Vec<u8> {
        let mut env = bound_env(&w.asm.chain_binding, &w.asset, &w.sig, &w.outs, &w.rp);
        if let Some(seed) = signer {
            let msg = crate::bound_auth_message(&w.asm.chain_binding, &env, &w.notes, keys);
            let sig = crate::test_bip340_sign(seed, &[0x07; 32], &msg).1;
            for _ in &w.notes {
                env.extend_from_slice(&sig);
            }
        }
        env
    }

    /// vin[0] is the commit output carrying `env`, the note inputs follow (the wallet's reveal layout).
    fn bound_tx_with_env(w: &BoundWorld, outputs: &[(u64, Vec<u8>)], env: &[u8]) -> Vec<u8> {
        let mut ins = vec![([0xee; 32], 0u32)];
        ins.extend(w.notes.iter().cloned());
        tx(&ins, outputs, Some(env))
    }

    /// A transfer the notes' owner (`AUTH_SEED`) authorized.
    fn bound_tx(w: &BoundWorld, outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let env = bound_env_signed(w, &output_keys(outputs, w.outs.len()), Some(&AUTH_SEED));
        bound_tx_with_env(w, outputs, &env)
    }

    #[test]
    fn a_bound_transfer_with_p2tr_outputs_onboards_both_notes_with_their_keys() {
        let mut w = bound_world();
        let (k1, k2) = ([0x63u8; 32], [0x62u8; 32]);
        let t = bound_tx(&w, &[(546, p2tr(&k1)), (546, p2tr(&k2))]);
        let (notes, live) = run_bound_block(&mut w, t);
        assert_eq!((notes, live), (2, 2), "both outputs onboarded; the two spent notes retired");
        let auths: Vec<[u8; 32]> = w.asm.state.live.entries().iter().map(|e| e.1 .2).collect();
        assert!(auths.contains(&k1) && auths.contains(&k2), "each note carries the x-only key of its own output");
    }

    /// The kernel and range proofs of a 0x39 transfer are verified once per path (assembler, relay guest), not
    /// twice: they are the most expensive thing the guest does per transfer.
    #[test]
    fn a_bound_transfer_is_verified_once_per_path() {
        let mut w = bound_world();
        let t = bound_tx(&w, &[(546, p2tr(&[0x63; 32])), (546, p2tr(&[0x62; 32]))]);
        crate::CONSERVATION_CHECKS.with(|c| c.set(0));
        let (notes, _) = run_bound_block(&mut w, t);
        assert_eq!(notes, 2);
        // assemble_relay runs the guest logic once itself and replay_relay runs it again from the stream
        assert_eq!(crate::CONSERVATION_CHECKS.with(|c| c.get()), 2, "one verification in the assembler, one in the replayed guest");
    }

    #[test]
    fn a_bound_transfer_whose_output_cannot_carry_a_key_onboards_nothing_and_the_stream_stays_in_sync() {
        // vout 1 is an OP_RETURN: the second commitment has no key to be homed at.
        let mut w = bound_world();
        let t = bound_tx(&w, &[(546, p2tr(&[0x63; 32])), (0, vec![0x6a, 0x01, 0x00])]);
        let (notes, live) = run_bound_block(&mut w, t);
        assert_eq!(notes, 0, "no note is onboarded when any output cannot carry a spend key");
        assert_eq!(live, 0, "no keyless note enters the live set; the spent inputs are retired regardless");
        assert_eq!(w.asm.state.spent_count, 3, "the two spent notes' nullifiers are in the spent set (sentinel + 2)");

        // a P2WPKH output (non-P2TR) is the same
        let mut w2 = bound_world();
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x77; 20]);
        let t2 = bound_tx(&w2, &[(546, p2tr(&[0x63; 32])), (546, p2wpkh)]);
        assert_eq!(run_bound_block(&mut w2, t2), (0, 0), "a non-P2TR output onboards nothing");

        // more commitments than outputs: the missing vout has no script at all
        let mut w3 = bound_world();
        let t3 = bound_tx(&w3, &[(546, p2tr(&[0x63; 32]))]);
        assert_eq!(run_bound_block(&mut w3, t3), (0, 0), "a commitment with no output onboards nothing");

        // a P2TR program whose key is all zero cannot be spent either
        let mut w4 = bound_world();
        let t4 = bound_tx(&w4, &[(546, p2tr(&[0x63; 32])), (546, p2tr(&[0u8; 32]))]);
        assert_eq!(run_bound_block(&mut w4, t4), (0, 0), "a zero key is not a spend authority");

        // nor can a P2TR program whose key is not the x of a curve point ([0x61; 32] is not)
        let mut w5 = bound_world();
        let t5 = bound_tx(&w5, &[(546, p2tr(&[0x63; 32])), (546, p2tr(&[0x61; 32]))]);
        assert_eq!(run_bound_block(&mut w5, t5), (0, 0), "a key off the curve is not a spend authority");
    }

    // ── 0x2B: a burn is authorized by a BIP-340 signature of the note's own key INSIDE the envelope, and by nothing else. ──

    /// An input that is not a note: it carries a burn's envelope (a note input is a key-path spend and carries none).
    const CARRIER: ([u8; 32], u32) = ([0xcc; 32], 0);

    fn mine() -> [u8; 32] {
        gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO)
    }

    fn src_nu(sc: &Scenario) -> [u8; 32] {
        nullifier(&btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH))
    }

    /// A reveal in the wallet layout, whichever way the burner arranges it: `vin[0]` is some other input whose script
    /// key is `script_key`, `vin[1]` is the minted note, the envelope is `env`.
    fn burn_at_vin1(sc: &Scenario, script_key: &[u8; 32], env: &[u8]) -> Vec<u8> {
        tx_keyed(&[([0xcc; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(env), script_key)
    }

    /// The note itself is `vin[0]` and carries the envelope (a script-path spend of the note).
    fn burn_at_vin0(sc: &Scenario, script_key: &[u8; 32], env: &[u8]) -> Vec<u8> {
        tx_keyed(&[(sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(env), script_key)
    }

    fn fold_one(sc: &mut Scenario, t: Vec<u8>) {
        let (blk, _t) = block(sc.tip, 102, vec![t]);
        let mut w = StreamWriter::new();
        let pv = sc.asm.assemble_relay(&mut w, 102, &[blk]);
        replay_relay(w.items, &pv);
    }

    /// The burn was recorded (burn_count starts at 1: the genesis sentinel) and the note was retired either way.
    fn burn_recorded(sc: &Scenario) -> bool {
        assert_eq!(sc.asm.state.live.len(), 0, "the spend retires the note, authorized or not (fail-closed)");
        sc.asm.state.burn_count == 2
    }

    #[test]
    fn a_burn_whose_envelope_rides_the_note_itself_is_not_recorded() {
        // A script-path spend of the note does not sign the whole transaction through the note's key, so the note's owner
        // has not fixed the inputs: the burn is not read, and the spend retires the note.
        let mut sc = minted();
        let env = burn_env(&src_nu(&sc), &mine(), &sc.asm.chain_binding, &sc.mint_txid);
        let t = burn_at_vin0(&sc, &[0x01; 32], &env);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc));
    }

    #[test]
    fn the_owners_signed_burn_is_honoured_at_another_input_whatever_the_script_key() {
        // The wallet's reveal: the envelope rides vin[0], the note vin[1]. The signature in the envelope is the authority,
        // so which key the tapscript names does not matter.
        let mut sc = minted();
        let env = burn_env(&src_nu(&sc), &mine(), &sc.asm.chain_binding, &sc.mint_txid);
        let t = burn_at_vin1(&sc, &[0xb0; 32], &env);
        fold_one(&mut sc, t);
        assert!(burn_recorded(&sc));
    }

    /// [`tx`] with a TACIT envelope on whichever inputs `envs` names; every other input has a plain key-path witness.
    fn tx_envs(inputs: &[([u8; 32], u32)], outputs: &[(u64, Vec<u8>)], envs: &[(usize, Vec<u8>)]) -> Vec<u8> {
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
            match envs.iter().find(|e| e.0 == i) {
                Some((_, p)) => {
                    let one = tx_keyed(&[([0; 32], 0)], &[], Some(p), &[0x01; 32]);
                    // strip version, marker, count, the one input, the zero output count and the locktime
                    t.extend_from_slice(&one[4 + 2 + 1 + 41 + 1..one.len() - 4]);
                }
                None => {
                    t.push(0x01);
                    t.push(0x40);
                    t.extend_from_slice(&[0u8; 0x40]);
                }
            }
        }
        t.extend_from_slice(&[0u8; 4]);
        t
    }

    #[test]
    fn the_owners_signed_burn_survives_an_input_prepended_in_front_of_it() {
        let mut sc = minted();
        let env = burn_env(&src_nu(&sc), &mine(), &sc.asm.chain_binding, &sc.mint_txid);
        let t = tx_envs(&[([0xcb; 32], 0), ([0xcc; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(1, env)]);
        fold_one(&mut sc, t);
        assert!(burn_recorded(&sc), "a prepended input must not hide the owner's burn");
    }

    #[test]
    fn the_owners_signed_burn_survives_a_prepended_input_with_its_own_envelope() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let env = burn_env(&src_nu(&sc), &mine(), &cb, &sc.mint_txid);
        let bobs = sign_burn(&burn_body(&ASSET, &src_nu(&sc), &[0xb0; 32], &cb), &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let t = tx_envs(&[([0xcc; 32], 0), ([0xcd; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, bobs), (1, env)]);
        fold_one(&mut sc, t);
        assert!(burn_recorded(&sc), "a decoy envelope on input 0 must not hide the owner's burn");
    }

    #[test]
    fn a_burn_at_a_later_input_still_needs_the_owners_signature() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let bobs = sign_burn(&burn_body(&ASSET, &src_nu(&sc), &[0xb0; 32], &cb), &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let t = tx_envs(&[([0xcc; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, bobs)]);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc));
    }

    #[test]
    fn two_signed_burns_of_one_note_in_one_transaction_record_the_first_only() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let other = gate_dest_commitment(&[0x2b; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO);
        let a = burn_env(&src_nu(&sc), &mine(), &cb, &sc.mint_txid);
        let b = burn_env(&src_nu(&sc), &other, &cb, &sc.mint_txid);
        let t = tx_envs(&[([0xcc; 32], 0), ([0xcd; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, a), (1, b)]);
        fold_one(&mut sc, t);
        assert!(burn_recorded(&sc), "exactly one burn");
    }

    #[test]
    fn a_note_moved_by_a_transfer_is_not_also_burned() {
        // One spent note, a valid owner-signed burn on a later input, and the check that a transfer switches it off is the
        // `transferred` flag; here the transfer fails (nobody signed it), so the owner's burn must still count.
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let env = burn_env(&src_nu(&sc), &mine(), &cb, &sc.mint_txid);
        let unsigned_transfer = bound_env(&cb, &ASSET, &[0u8; 64], &[[2u8; 33]], &[0u8; 8]);
        let t = tx_envs(&[([0xcc; 32], 0), ([0xcd; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, unsigned_transfer), (1, env)]);
        fold_one(&mut sc, t);
        assert!(burn_recorded(&sc));
    }

    #[test]
    fn a_valid_transfer_and_a_signed_burn_of_the_same_note_in_one_transaction_do_not_both_apply() {
        for with_transfer in [true, false] {
            let mut w = bound_world_of("conserving_m1");
            assert_eq!(w.notes.len(), 1);
            let cb = w.asm.chain_binding;
            let (txid, vout) = w.notes[0];
            let (cx, cy) = *w.asm.openings.get(&outpoint_key(&txid, vout)).unwrap();
            let nu = nullifier(&crate::btc_note_leaf_bound(&w.asset, &cx, &cy, &AUTH, &cb));
            let outputs = [(546, p2tr(&[0x63; 32]))];
            let burn = sign_burn(&burn_body(&w.asset, &nu, &mine(), &cb), &cb, &txid, vout, &AUTH_SEED);
            let mut envs = vec![(2usize, burn)];
            if with_transfer {
                envs.push((0, bound_env_signed(&w, &output_keys(&outputs, 1), Some(&AUTH_SEED))));
            }
            let t = tx_envs(&[([0xee; 32], 0), (txid, vout), ([0xef; 32], 0)], &outputs, &envs);
            let burns_before = w.asm.state.burn_count;
            let (notes, _) = run_bound_block(&mut w, t);
            let burned = w.asm.state.burn_count - burns_before;
            if with_transfer {
                assert_eq!((notes, burned), (1, 0), "the transfer applies and no burn is recorded beside it");
            } else {
                assert_eq!((notes, burned), (0, 1), "the same burn is valid on its own, so the case above is a real conflict");
            }
        }
    }

    #[test]
    fn signature_checks_for_one_transactions_burns_are_capped() {
        let sc = minted();
        let cb = sc.asm.chain_binding;
        let good = burn_env(&src_nu(&sc), &mine(), &cb, &sc.mint_txid);
        let bad = sign_burn(&burn_body(&ASSET, &src_nu(&sc), &mine(), &cb), &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let cap = crate::gate_relay::MAX_BURN_SIG_CHECKS as usize;
        for (junk, found) in [(cap - 1, 1usize), (cap, 0)] {
            // `junk` carriers with envelopes another key signed, then the carrier of the owner's, then the note (key path)
            let mut envs: Vec<(usize, Vec<u8>)> = (0..junk).map(|i| (i, bad.clone())).collect();
            envs.push((junk, good.clone()));
            let mut ins: Vec<([u8; 32], u32)> = (0..=junk).map(|i| ([0x80 + i as u8; 32], 0)).collect();
            ins.push((sc.mint_txid, 0));
            let t = tx_envs(&ins, &[(546, p2tr(&[0x55; 32]))], &envs);
            let mut spent = TxSpends::default();
            spent.push(crate::DetectedSpend {
                outpoint: outpoint_key(&sc.mint_txid, 0), nu: src_nu(&sc), prev_txid: sc.mint_txid, prev_vout: 0,
                cx: sc.cx, cy: sc.cy, asset: ASSET, auth_key: AUTH, bound: 0, vin_index: junk + 1,
            });
            assert_eq!(crate::gate_relay::tx_burns(&t, &spent, &cb).len(), found);
        }
    }

    /// Envelopes for this deployment that name no note the transaction spends check no signature, and they are counted
    /// all the same: after `MAX_BURN_ENVELOPES` of them nothing more is read, so what a transaction can make the relay
    /// compare does not grow with its size.
    #[test]
    fn envelopes_read_for_one_transactions_burns_are_capped() {
        let sc = minted();
        let cb = sc.asm.chain_binding;
        let good = burn_env(&src_nu(&sc), &mine(), &cb, &sc.mint_txid);
        // this deployment, another note: no spent note matches it, so no signature is checked for it
        let other = sign_burn(&burn_body(&ASSET, &[0x77; 32], &mine(), &cb), &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let cap = crate::gate_relay::MAX_BURN_ENVELOPES as usize;
        for (junk, found) in [(cap - 1, 1usize), (cap, 0)] {
            // `junk` carriers with envelopes that name no spent note, then the carrier of the owner's, then the note (key path)
            let mut envs: Vec<(usize, Vec<u8>)> = (0..junk).map(|i| (i, other.clone())).collect();
            envs.push((junk, good.clone()));
            let mut ins: Vec<([u8; 32], u32)> = (0..=junk).map(|i| ([0x80 + i as u8; 32], 0)).collect();
            ins.push((sc.mint_txid, 0));
            let t = tx_envs(&ins, &[(546, p2tr(&[0x55; 32]))], &envs);
            let mut spent = TxSpends::default();
            spent.push(crate::DetectedSpend {
                outpoint: outpoint_key(&sc.mint_txid, 0), nu: src_nu(&sc), prev_txid: sc.mint_txid, prev_vout: 0,
                cx: sc.cx, cy: sc.cy, asset: ASSET, auth_key: AUTH, bound: 0, vin_index: junk + 1,
            });
            assert_eq!(crate::gate_relay::tx_burns(&t, &spent, &cb).len(), found);
        }
        // envelopes for another deployment are not counted: sixteen of them ahead of the owner's change nothing
        let elsewhere = sign_burn(&burn_body(&ASSET, &src_nu(&sc), &mine(), &[0x5a; 32]), &[0x5a; 32], &sc.mint_txid, 0, &[0xb0; 32]);
        let mut envs: Vec<(usize, Vec<u8>)> = (0..cap).map(|i| (i, elsewhere.clone())).collect();
        envs.push((cap, good.clone()));
        let mut ins: Vec<([u8; 32], u32)> = (0..=cap).map(|i| ([0x80 + i as u8; 32], 0)).collect();
        ins.push((sc.mint_txid, 0));
        let t = tx_envs(&ins, &[(546, p2tr(&[0x55; 32]))], &envs);
        let mut spent = TxSpends::default();
        spent.push(crate::DetectedSpend {
            outpoint: outpoint_key(&sc.mint_txid, 0), nu: src_nu(&sc), prev_txid: sc.mint_txid, prev_vout: 0,
            cx: sc.cx, cy: sc.cy, asset: ASSET, auth_key: AUTH, bound: 0, vin_index: cap + 1,
        });
        assert_eq!(crate::gate_relay::tx_burns(&t, &spent, &cb).len(), 1);
    }

    /// Two notes of `AUTH` (units 1000 and 2000, so distinct leaves and nullifiers), minted in block 101.
    fn two_minted() -> (GateAssembler, [u8; 32], [(([u8; 32], [u8; 32]), [u8; 32], [u8; 32]); 2]) {
        let mut asm = fresh();
        let (ca, cbb) = (pedersen_commit_xy(UNITS, &[0u8; 32]), pedersen_commit_xy(2 * UNITS, &[0u8; 32]));
        asm.record_crossout(CrossOutEntry { claim_id: CLAIM_A, dest_commitment: btc_note_leaf(&ASSET, &ca.0, &ca.1, &AUTH), bridge_id: ASSET, units: UNITS, time: EARLIER });
        asm.record_crossout(CrossOutEntry { claim_id: CLAIM_B, dest_commitment: btc_note_leaf(&ASSET, &cbb.0, &cbb.1, &AUTH), bridge_id: ASSET, units: 2 * UNITS, time: EARLIER });
        let ma = tx(&[([0x02; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&CLAIM_A, &ca.0, &ca.1, UNITS)));
        let mb = tx(&[([0x03; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&CLAIM_B, &cbb.0, &cbb.1, 2 * UNITS)));
        let (ta, tb) = (bitcoin::compute_txid(&ma).unwrap(), bitcoin::compute_txid(&mb).unwrap());
        let (b101, tip) = block([0xaa; 32], 101, vec![ma, mb]);
        one_batch(&mut asm, 101, &[b101]);
        assert_eq!(asm.state.live.len(), 2);
        let nu = |c: &([u8; 32], [u8; 32])| nullifier(&btc_note_leaf(&ASSET, &c.0, &c.1, &AUTH));
        (asm, tip, [(ca, nu(&ca), ta), (cbb, nu(&cbb), tb)])
    }

    #[test]
    fn one_transaction_burns_two_notes_when_each_owner_signed_its_own() {
        let (mut asm, tip, [(_, nua, ta), (_, nub, tb)]) = two_minted();
        let cb = asm.chain_binding;
        let other = gate_dest_commitment(&[0x2b; 32], 1950, &memo_hash(&PINNED_MEMO), &FEE_TO);
        let (ea, eb) = (burn_env(&nua, &mine(), &cb, &ta), burn_env(&nub, &other, &cb, &tb));
        let t = tx_envs(&[([0xc1; 32], 0), ([0xc2; 32], 0), (ta, 0), (tb, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, eb), (1, ea)]);
        let (blk, _) = block(tip, 102, vec![t]);
        one_batch(&mut asm, 102, &[blk]);
        assert_eq!((asm.state.live.len(), asm.state.burn_count), (0, 3), "both notes retired, both burns recorded");
        assert_eq!(asm.burns.root(), asm.state.burn_root);
    }

    #[test]
    fn a_second_note_without_an_envelope_does_not_drop_the_first_notes_burn() {
        let (mut asm, tip, [(_, nua, ta), (_, _, tb)]) = two_minted();
        let cb = asm.chain_binding;
        let t = tx_envs(&[([0xc1; 32], 0), (ta, 0), (tb, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, burn_env(&nua, &mine(), &cb, &ta))]);
        let (blk, _) = block(tip, 102, vec![t]);
        one_batch(&mut asm, 102, &[blk]);
        assert_eq!((asm.state.live.len(), asm.state.burn_count), (0, 2), "both notes retired, the signed burn recorded");
    }

    #[test]
    fn no_burn_is_read_unless_every_note_input_signs_the_whole_transaction() {
        // An ANYONECANPAY (0x81) or SINGLE (0x83) key-path signature on any note input lets others change the inputs, so no
        // burn of that transaction is read; SIGHASH_ALL (0x01) is the explicit form of the default.
        for (byte, burns) in [(None, 1u64), (Some(0x01u8), 1), (Some(0x81), 0), (Some(0x83), 0)] {
            let mut sc = minted();
            let env = burn_env(&src_nu(&sc), &mine(), &sc.asm.chain_binding, &sc.mint_txid);
            let mut t = tx_envs(&[CARRIER, (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], &[(0, env)]);
            if let Some(b) = byte {
                // the note's witness is the last one: [01 40 <64 zero bytes>] then the locktime
                let at = t.len() - 4 - 66;
                assert_eq!(&t[at..at + 2], &[0x01, 0x40]);
                t[at + 1] = 0x41;
                t.insert(at + 2 + 64, b);
            }
            fold_one(&mut sc, t);
            assert_eq!(sc.asm.state.live.len(), 0);
            assert_eq!(sc.asm.state.burn_count - 1, burns, "sighash {byte:?}");
        }
    }

    #[test]
    #[should_panic(expected = "a cursor names a block and its transaction count")]
    fn an_all_zero_cursor_is_refused() {
        let mut w = StreamWriter::new();
        let z = [0u8; 32];
        w.r32(&z).u64(0).r32(&z).u64(0).r32(&z).u64(0).r32(&z).u64(0).u64(0).r32(&z).u64(0).u64(0).r32(&z);
        for _ in 0..11 {
            w.u32(0);
        }
        w.u64(0).r32(&z).u64(0);
        w.u32(1).r32(&z).u32(0).u32(0).u32(0).u32(0).r32(&z);
        crate::gate_relay::read_prior_state(&mut StreamReader::new(w.items));
    }

    #[test]
    fn a_signed_burn_for_another_deployment_takes_no_place_in_the_burn_set() {
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let body = burn_body(&ASSET, &src_nu(&sc), &mine(), &[0x5d; 32]);
        let env = sign_burn(&body, &cb, &sc.mint_txid, 0, &AUTH_SEED);
        let t = burn_at_vin1(&sc, &AUTH, &env);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc));
    }

    #[test]
    fn a_burn_envelope_planted_by_a_co_input_does_not_burn_someone_elses_note() {
        // Alice's note is at vin[1]; Bob controls vin[0], the tapscript key and the whole envelope: he names her note's
        // nullifier and a destination of his and signs with HIS key. The signature does not verify under her note's key.
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let bobs_dest = gate_dest_commitment(&[0xb0; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO);
        let body = burn_body(&ASSET, &src_nu(&sc), &bobs_dest, &cb);
        let env = sign_burn(&body, &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let t = burn_at_vin1(&sc, &[0xb0; 32], &env);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc), "no burn is recorded for an envelope the note's owner did not sign");
        assert_eq!(sc.asm.state.spent_count, 2);
    }

    #[test]
    fn an_envelope_with_an_empty_or_garbage_signature_burns_nothing() {
        // The attack shape: the attacker claims a victim's key as the tapscript signer and has no
        // signature of the victim's. Whatever the script says, the 64 bytes must verify under the note's own key.
        for sig in [[0u8; 64], [0xffu8; 64], [0x01u8; 64]] {
            let mut sc = minted();
            let mut env = burn_body(&ASSET, &src_nu(&sc), &mine(), &sc.asm.chain_binding);
            env.extend_from_slice(&sig);
            let t = burn_at_vin1(&sc, &AUTH, &env);
            fold_one(&mut sc, t);
            assert!(!burn_recorded(&sc), "a signature that does not verify authorizes nothing");
        }
    }

    #[test]
    fn an_unsigned_161_byte_burn_envelope_is_not_a_burn() {
        let mut sc = minted();
        let env = burn_body(&ASSET, &src_nu(&sc), &mine(), &sc.asm.chain_binding);
        assert_eq!(env.len(), 161);
        let t = burn_at_vin1(&sc, &AUTH, &env);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc), "the legacy unsigned shape is not accepted");
    }

    #[test]
    fn a_signed_burn_cannot_be_lifted_onto_another_outpoint_chain_destination_or_target() {
        let cases: Vec<(&str, Box<dyn Fn(&Scenario) -> Vec<u8>>)> = vec![
            ("another outpoint", Box::new(|sc| {
                let cb = sc.asm.chain_binding;
                sign_burn(&burn_body(&ASSET, &src_nu(sc), &mine(), &cb), &cb, &sc.mint_txid, 1, &AUTH_SEED)
            })),
            ("another txid", Box::new(|sc| {
                let cb = sc.asm.chain_binding;
                sign_burn(&burn_body(&ASSET, &src_nu(sc), &mine(), &cb), &cb, &[0xee; 32], 0, &AUTH_SEED)
            })),
            ("another deployment", Box::new(|sc| {
                let cb = sc.asm.chain_binding;
                sign_burn(&burn_body(&ASSET, &src_nu(sc), &mine(), &cb), &[0xdd; 32], &sc.mint_txid, 0, &AUTH_SEED)
            })),
            ("a swapped destination", Box::new(|sc| {
                let cb = sc.asm.chain_binding;
                let mut e = sign_burn(&burn_body(&ASSET, &src_nu(sc), &mine(), &cb), &cb, &sc.mint_txid, 0, &AUTH_SEED);
                e[97..129].copy_from_slice(&[0x77; 32]);
                e
            })),
            ("a swapped target generation", Box::new(|sc| {
                let cb = sc.asm.chain_binding;
                let mut e = sign_burn(&burn_body(&ASSET, &src_nu(sc), &mine(), &cb), &cb, &sc.mint_txid, 0, &AUTH_SEED);
                e[129..161].copy_from_slice(&[0x66; 32]);
                e
            })),
        ];
        for (name, mk) in cases {
            let mut sc = minted();
            let env = mk(&sc);
            let t = burn_at_vin1(&sc, &AUTH, &env);
            fold_one(&mut sc, t);
            assert!(!burn_recorded(&sc), "a signature for {name} must not authorize this burn");
        }
    }

    #[test]
    fn the_burn_source_rule_is_the_one_the_guest_and_the_assembler_share() {
        use crate::gate_relay::burn_envelope_authorized;
        let cb = [0x5c; 32];
        let spend = |auth: [u8; 32]| crate::DetectedSpend {
            outpoint: [0; 32], nu: [0; 32], prev_txid: [0x21; 32], prev_vout: 3, cx: [0; 32], cy: [0; 32], asset: ASSET, auth_key: auth,
            bound: 0, vin_index: 0,
        };
        let body = burn_body(&ASSET, &[0x33; 32], &[0x44; 32], &cb);
        let sig_of = |seed: &[u8; 32]| {
            let msg = crate::burn_auth_message(&cb, &body, &[0x21; 32], 3);
            crate::test_bip340_sign(seed, &[0x07; 32], &msg).1
        };
        assert!(burn_envelope_authorized(&spend(AUTH), &cb, &body, &sig_of(&AUTH_SEED)), "the note's own signature");
        assert!(!burn_envelope_authorized(&spend(AUTH), &cb, &body, &sig_of(&[0xb0; 32])), "someone else's signature");
        assert!(!burn_envelope_authorized(&spend(AUTH), &cb, &body, &[0u8; 64]), "an empty signature");
        assert!(!burn_envelope_authorized(&spend(AUTH), &[0x5d; 32], &body, &sig_of(&AUTH_SEED)), "another deployment");
        assert!(!burn_envelope_authorized(&spend(AUTH), &cb, &body[..160], &sig_of(&AUTH_SEED)), "a truncated body");
        let b0 = crate::test_bip340_sign(&[0xb0; 32], &[0x07; 32], &[0u8; 32]).0;
        assert!(!burn_envelope_authorized(&spend([0; 32]), &cb, &body, &sig_of(&[0xb0; 32])), "a keyless note cannot be burned by any key");
        assert_ne!(b0, [0u8; 32]);
    }

    // ── leads B (co-signer / forged input): extra angles on the 0x2B authority, checked against the current guest ──

    #[test]
    fn attacker_signed_burn_under_a_script_that_names_the_victims_key_burns_nothing() {
        // The "forged input script" shape: vin[0] is the attacker's; its tapscript names the VICTIM's key (the extractor never
        // ties the script to a spent output and ignores anything after the first OP_ENDIF), and the envelope is signed
        // by the ATTACKER's key over the exactly-correct message for the victim's outpoint. Only the note's own key counts.
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let bobs_dest = gate_dest_commitment(&[0xb0; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO);
        let env = sign_burn(&burn_body(&ASSET, &src_nu(&sc), &bobs_dest, &cb), &cb, &sc.mint_txid, 0, &[0xb0; 32]);
        let t = burn_at_vin1(&sc, &AUTH, &env);
        fold_one(&mut sc, t);
        assert!(!burn_recorded(&sc), "a script naming the victim's key authorizes nothing");
    }

    #[test]
    fn a_script_sig_that_spells_a_tracked_outpoint_is_not_a_spend_of_it() {
        // The vin scan resolves the PREVOUT outpoint field only. A scriptSig that carries the victim's outpoint bytes does
        // not make the input claim the note.
        let sc = minted();
        let mut t = vec![0x02, 0, 0, 0, 0x00, 0x01, 0x01];
        t.extend_from_slice(&[0xcc; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(36);
        t.extend_from_slice(&sc.mint_txid);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&[0xfd, 0xff, 0xff, 0xff]);
        t.push(0x01);
        t.extend_from_slice(&546u64.to_le_bytes());
        t.extend(varint(p2tr(&[0x55; 32]).len()));
        t.extend_from_slice(&p2tr(&[0x55; 32]));
        t.extend_from_slice(&[0x01, 0x40]);
        t.extend_from_slice(&[0u8; 0x40]);
        t.extend_from_slice(&[0u8; 4]);
        let mut state = GateScan { live: sc.asm.state.live.clone(), ..GateScan::genesis() };
        let inputs = bitcoin::extract_inputs(&t).expect("inputs");
        for (i, input) in inputs.iter().enumerate() {
            let hit = spend_input(&mut state, &sc.asm.chain_binding, input, i, |_| panic!("no opening may be read"));
            assert!(hit.is_none(), "the outpoint spelled inside a scriptSig is not an input of the tx");
        }
        assert_eq!(state.live.len(), 1, "the victim's note stays live");
    }

    #[test]
    fn a_bound_transfer_whose_payload_the_notes_owner_never_signed_must_not_onboard() {
        // The notes (homed at AUTH) are spent at vin[1] and vin[2]; vin[0], the input that carries the envelope, is another
        // party's (0xee), and so are the keys of both outputs. Nothing in the envelope is authorized by AUTH's key. The only
        // other things asked of the note spends are a witness sig that commits to the outputs (a real
        // owner's signature would be there on Bitcoin) and the kernel, whose secret is the blinding difference, which the
        // envelope's author knows for any note whose opening is public (every 0x6F-minted note: zero blinding).
        let attacker = [0xa7u8; 32];
        let outs = [(546, p2tr(&attacker)), (546, p2tr(&attacker))];
        let keys = output_keys(&outs, 2);
        let cases: Vec<(&str, Option<[u8; 32]>)> = vec![
            ("no authorization at all", None),
            ("signed by the co-signer's own key", Some([0xb0; 32])),
        ];
        for (name, signer) in cases {
            let mut w = bound_world();
            let env = bound_env_signed(&w, &keys, signer.as_ref());
            let t = bound_tx_with_env(&w, &outs, &env);
            assert_eq!(run_bound_block(&mut w, t), (0, 0), "{name}: a transfer no spent note's key authorized onboards nothing");
        }
    }

    #[test]
    fn an_owner_signed_bound_transfer_cannot_be_lifted_onto_other_outputs_or_another_deployment() {
        // The owner signs a transfer homing its outputs at k1, k2. The same signed body re-used in a transaction that homes
        // them at the attacker's keys (or a body re-targeted at another deployment) is not what the owner signed.
        let (k1, k2, attacker) = ([0x63u8; 32], [0x62u8; 32], [0xa7u8; 32]);
        let honest = [(546, p2tr(&k1)), (546, p2tr(&k2))];
        let hostile = [(546, p2tr(&attacker)), (546, p2tr(&k2))];
        let mut w = bound_world();
        let env = bound_env_signed(&w, &output_keys(&honest, 2), Some(&AUTH_SEED));
        let t = bound_tx_with_env(&w, &hostile, &env);
        assert_eq!(run_bound_block(&mut w, t), (0, 0), "a signature for other output keys authorizes nothing");

        // one note's signature missing (a single signature for two spent notes)
        let mut w = bound_world();
        let mut short = bound_env_signed(&w, &output_keys(&honest, 2), Some(&AUTH_SEED));
        short.truncate(short.len() - 64);
        let t = bound_tx_with_env(&w, &honest, &short);
        assert_eq!(run_bound_block(&mut w, t), (0, 0), "one signature per spent note is required");

        // the honest transfer still folds
        let mut w = bound_world();
        let t = bound_tx(&w, &honest);
        assert_eq!(run_bound_block(&mut w, t), (2, 2), "the owner's own signed transfer is honoured");
    }

    // ── Proofs that stop inside a block. ──

    /// A state with live notes, and one block that does everything to them: a cross-out mint, a bound transfer of two
    /// notes, a burn of a minted note, and a plain spend of another beside untracked inputs.
    fn busy() -> (GateAssembler, Block) {
        let mut w = bound_world();
        let (cx, cy) = pedersen_commit_xy(UNITS, &[0u8; 32]);
        for claim in [CLAIM_A, CLAIM_B, [0x79; 32]] {
            w.asm.record_crossout(entry_at(claim, EARLIER));
        }
        let (a, b) = (mint_of(&CLAIM_A, 0x21), mint_of(&CLAIM_B, 0x22));
        let (ta, tb) = (bitcoin::compute_txid(&a).unwrap(), bitcoin::compute_txid(&b).unwrap());
        let (b101, tip) = block([0xaa; 32], 101, vec![a, b]);
        one_batch(&mut w.asm, 101, &[b101]);
        assert_eq!(w.asm.state.live.len(), 4);
        let nu = nullifier(&btc_note_leaf(&ASSET, &cx, &cy, &AUTH));
        let env = burn_env(&nu, &mine(), &w.asm.chain_binding, &ta);
        let txs = vec![
            mint_of(&[0x79; 32], 0x23),
            bound_tx(&w, &[(546, p2tr(&[0x63; 32])), (546, p2tr(&[0x62; 32]))]),
            tx(&[([0xcc; 32], 0), (ta, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&env)),
            tx(&[([0xcd; 32], 0), (tb, 0), ([0xce; 32], 1)], &[(546, p2tr(&[0x66; 32]))], None),
        ];
        let (blk, _) = block(tip, 102, txs);
        (w.asm, blk)
    }

    /// Every place a proof of `block` may stop, in order.
    fn stops_of(block: &Block) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        for (t, tx) in block.txs.iter().enumerate() {
            for v in 0..=bitcoin::extract_inputs(tx).unwrap().len() {
                out.push((t as u32, v as u32));
            }
        }
        out
    }

    fn proof(asm: &mut GateAssembler, blocks: &[Block], stop: Option<(u32, u32)>) -> Vec<u8> {
        let mut w = StreamWriter::new();
        let anchor = asm.next_anchor();
        let before = asm.state.digest();
        let pv = asm.assemble_relay_until(&mut w, None, anchor, blocks, stop);
        replay_relay(w.items, &pv);
        assert_eq!(word_of(&pv, 1), before, "a proof starts from the digest the previous one committed");
        assert_eq!(word_of(&pv, 2), asm.state.digest());
        pv
    }

    #[test]
    fn a_block_folded_in_two_proofs_ends_where_one_proof_does_wherever_it_is_cut() {
        let (start, blk) = busy();
        let mut whole = start.clone();
        let one = proof(&mut whole, std::slice::from_ref(&blk), None);
        assert_eq!((whole.state.crossouts_folded(), whole.state.burn_count, whole.state.live.len()), (3, 2, 3));
        let stops = stops_of(&blk);
        assert!(stops.len() > 12);
        for stop in stops {
            let mut asm = start.clone();
            proof(&mut asm, std::slice::from_ref(&blk), Some(stop));
            let last = proof(&mut asm, std::slice::from_ref(&blk), None);
            assert_eq!(asm.state.digest(), whole.state.digest(), "cut at {stop:?}");
            assert_eq!(&last[2 * 32..], &one[2 * 32..], "the finishing proof commits what the single proof does, cut at {stop:?}");
        }
    }

    #[test]
    fn a_block_folded_in_as_many_proofs_as_there_are_cuts_ends_in_the_same_state() {
        let (start, blk) = busy();
        let mut whole = start.clone();
        proof(&mut whole, std::slice::from_ref(&blk), None);
        let mut asm = start.clone();
        for stop in stops_of(&blk).into_iter().skip(1) {
            proof(&mut asm, std::slice::from_ref(&blk), Some(stop));
            assert!(asm.state.cursor.is_some());
        }
        proof(&mut asm, std::slice::from_ref(&blk), None);
        assert_eq!(asm.state.digest(), whole.state.digest());
    }

    #[test]
    fn any_increasing_choice_of_cuts_ends_in_the_same_state() {
        let (start, blk) = busy();
        let mut whole = start.clone();
        proof(&mut whole, std::slice::from_ref(&blk), None);
        let stops = stops_of(&blk);
        for trial in 0u32..40 {
            let mut asm = start.clone();
            for (i, stop) in stops.iter().enumerate() {
                if kn(&[b"cut", &trial.to_be_bytes(), &(i as u32).to_be_bytes()])[0] < 80 {
                    proof(&mut asm, std::slice::from_ref(&blk), Some(*stop));
                }
            }
            proof(&mut asm, std::slice::from_ref(&blk), None);
            assert_eq!(asm.state.digest(), whole.state.digest(), "trial {trial}");
        }
    }

    #[test]
    fn a_proof_that_stops_commits_no_roots_and_names_its_block_and_cutoff() {
        let (mut asm, blk) = busy();
        let pv = proof(&mut asm, std::slice::from_ref(&blk), Some((3, 1)));
        assert_eq!(word_of(&pv, 3), <[u8; 32]>::try_from(&blk.header[4..36]).unwrap());
        assert_eq!(word_of(&pv, 4), double_sha256(&blk.header));
        assert_eq!(u64_of(&pv, 5), 102);
        assert_eq!((word_of(&pv, 6), word_of(&pv, 7)), ([0; 32], [0; 32]));
        assert_eq!(u64_of(&pv, 10), asm.state.cutoff);
        let pv = proof(&mut asm, std::slice::from_ref(&blk), None);
        assert_eq!((word_of(&pv, 6), word_of(&pv, 7)), (asm.state.pool_root, asm.state.burn_root));
        assert_ne!(word_of(&pv, 6), [0; 32]);
    }

    #[test]
    fn a_finishing_proof_may_go_on_to_later_blocks() {
        let (start, blk) = busy();
        let (b103, _) = block(double_sha256(&blk.header), 103, vec![]);
        let mut whole = start.clone();
        proof(&mut whole, &[blk.clone(), b103.clone()], None);
        let mut asm = start.clone();
        proof(&mut asm, std::slice::from_ref(&blk), Some((2, 1)));
        let pv = proof(&mut asm, &[blk.clone(), b103.clone()], None);
        assert_eq!(asm.state.digest(), whole.state.digest());
        assert_eq!((u64_of(&pv, 5), word_of(&pv, 4)), (103, double_sha256(&b103.header)));
    }

    #[test]
    fn a_state_stopped_in_a_block_continues_with_that_block_only() {
        let (mut asm, blk) = busy();
        let prev: [u8; 32] = blk.header[4..36].try_into().unwrap();
        let start = asm.clone();
        proof(&mut asm, std::slice::from_ref(&blk), Some((2, 0)));
        let (other, _) = block(prev, 102, vec![mint_of(&[0x79; 32], 0x31)]);
        assert_ne!(other.header, blk.header);
        let mut w = StreamWriter::new();
        asm.clone().assemble_relay(&mut w, 102, std::slice::from_ref(&blk));
        let at = w.items.iter().position(|x| *x == Item::Bytes(blk.header.clone())).unwrap();
        w.items[at] = Item::Bytes(other.header.clone());
        refused_with(w.items.clone(), "starts with the block it stopped in");
        // the next height is not on offer either
        w.items[at] = Item::Bytes(blk.header.clone());
        w.items[at - 2] = Item::U64(103);
        refused_with(w.items, "starts at the height it stopped in");
        // the other block is folded from the state between blocks, as if the first had never been started
        let mut again = start;
        proof(&mut again, std::slice::from_ref(&other), None);
        assert_eq!(again.state.height, 102);
    }

    #[test]
    fn a_stop_that_is_not_ahead_in_the_block_is_refused() {
        let (start, blk) = busy();
        for bad in [(99u32, 0u32), (2, 9)] {
            let mut w = StreamWriter::new();
            let mut asm = start.clone();
            asm.assemble_relay_until(&mut w, None, 102, std::slice::from_ref(&blk), Some((2, 1)));
            let at = w.items.windows(3).position(|x| x == [Item::U32(1), Item::U32(2), Item::U32(1)]).expect("stop");
            w.items[at + 1] = Item::U32(bad.0);
            w.items[at + 2] = Item::U32(bad.1);
            let items = w.items;
            assert!(std::panic::catch_unwind(move || run_relay(&mut StreamReader::new(items))).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_proof_that_stops_holds_one_block() {
        let (mut asm, blk) = busy();
        let (b103, _) = block(double_sha256(&blk.header), 103, vec![]);
        let mut w = StreamWriter::new();
        asm.clone().assemble_relay_until(&mut w, None, 102, std::slice::from_ref(&blk), Some((2, 1)));
        let h = w.items.iter().position(|x| *x == Item::Bytes(blk.header.clone())).unwrap();
        w.items[h - 1] = Item::U32(2);
        w.items.insert(h + 1, Item::Bytes(b103.header));
        refused_with(w.items, "holds that block only");
        let _ = &mut asm;
    }

    #[test]
    fn the_spends_a_resumed_transaction_is_handed_must_be_the_ones_it_found() {
        let (mut asm, blk) = busy();
        // stop after the burn transaction's last input: one spend is pending
        proof(&mut asm, std::slice::from_ref(&blk), Some((3, 2)));
        assert_eq!(asm.state.cursor.unwrap().n_spends, 1);
        let mut w = StreamWriter::new();
        asm.clone().assemble_relay(&mut w, 102, std::slice::from_ref(&blk));
        let at = w.items.iter().position(|x| matches!(x, Item::U8(_))).expect("the record's tag byte");
        for (offset, forged) in [(0usize, Item::U8(1)), (1, Item::Bytes(vec![0x42; 32])), (3, Item::Bytes(vec![0x42; 32]))] {
            let mut items = w.items.clone();
            assert_ne!(items[at - offset], forged);
            items[at - offset] = forged;
            refused_with(items, "not the ones the cursor holds");
        }
    }

    /// More spends than an envelope can speak for: they are all retired, across any number of proofs, and the transaction's
    /// envelope onboards nothing.
    #[test]
    fn a_transaction_spending_more_notes_than_an_envelope_counts_retires_them_all() {
        let mut asm = fresh();
        let asset = [0x11; 32];
        let n = 300u32;
        let mut inputs = Vec::new();
        for i in 0..n {
            let txid = kn(&[b"wide", &i.to_be_bytes()]);
            let (cx, cy) = pedersen_commit_xy(u64::from(i) + 1, &[0u8; 32]);
            asm.seed_note(&txid, 0, &asset, &AUTH, 0, cx, cy);
            inputs.push((txid, 0u32));
        }
        let env = bound_env(&asm.chain_binding, &asset, &[1; 64], &[[2; 33]], &[3; 10]);
        let wide = tx(&inputs, &[(546, p2tr(&[0x63; 32]))], Some(&env));
        let (blk, _) = block([0xaa; 32], 101, vec![wide]);
        let mut whole = asm.clone();
        proof(&mut whole, std::slice::from_ref(&blk), None);
        assert_eq!((whole.state.live.len(), whole.state.spent_count, whole.state.note_count), (0, 301, 0));
        for stop in [100u32, 255, 256, 299, 300] {
            let mut cut = asm.clone();
            proof(&mut cut, std::slice::from_ref(&blk), Some((1, 40)));
            proof(&mut cut, std::slice::from_ref(&blk), Some((1, stop)));
            proof(&mut cut, std::slice::from_ref(&blk), None);
            assert_eq!(cut.state.digest(), whole.state.digest(), "cut at input {stop}");
        }
    }

    // ── Proofs that only take in log entries. ──

    #[test]
    fn a_log_backlog_can_be_taken_in_over_proofs_that_read_no_blocks() {
        let mut start = fresh();
        for i in 0..9u8 {
            start.record_crossout(entry_at([0x90 + i; 32], EARLIER));
        }
        let (blk, _) = block([0xaa; 32], 101, vec![mint_of(&[0x98; 32], 0x02)]);
        let mut whole = start.clone();
        one_batch(&mut whole, 101, std::slice::from_ref(&blk));
        let mut asm = start.clone();
        for upto in [2u64, 7] {
            let mut w = StreamWriter::new();
            let pv = asm.assemble_log(&mut w, upto);
            replay_relay(w.items, &pv);
            assert_eq!(u64_of(&pv, 8), upto);
            assert_eq!(word_of(&pv, 9), asm.state.crossout_hash);
            for word in [3usize, 4, 6, 7, 10] {
                assert_eq!(word_of(&pv, word), [0u8; 32], "word {word}");
            }
        }
        one_batch(&mut asm, 101, std::slice::from_ref(&blk));
        assert_eq!(asm.state.crossouts_folded(), 1);
        assert_eq!(asm.state.digest(), whole.state.digest());
    }

    #[test]
    fn a_proof_with_no_blocks_takes_in_something() {
        let mut asm = fresh();
        asm.record_crossout(entry_at(CLAIM_A, EARLIER));
        let mut w = StreamWriter::new();
        asm.clone().assemble_log(&mut w, 1);
        let at = w.items.iter().position(|x| *x == Item::U32(1) ).unwrap();
        assert_eq!(at, ENTRIES_AT);
        let mut items = w.items[..ENTRIES_AT].to_vec();
        items.push(Item::U32(0));
        items.extend([Item::U64(101), Item::U32(0)]);
        refused_with(items, "takes in at least one log entry");
    }

    #[test]
    fn a_proof_with_no_blocks_does_not_start_inside_a_block() {
        let (mut asm, blk) = busy();
        asm.record_crossout(entry_at([0x7a; 32], T0 as u64 + 9_000_000));
        proof(&mut asm, std::slice::from_ref(&blk), Some((2, 0)));
        let mut idle = asm.clone();
        idle.state.cursor = None;
        let mut w = StreamWriter::new();
        idle.assemble_log(&mut w, 4);
        let mut head = StreamWriter::new();
        asm.write_prior_state(&mut head);
        let flag = w.items.iter().enumerate().skip(2 + head.items.len() - 7).find(|(_, x)| **x == Item::U32(0)).unwrap().0;
        let mut items = w.items[..2].to_vec();
        items.extend(head.items);
        items.extend_from_slice(&w.items[flag + 1..]);
        refused_with(items, "starts between blocks");
    }

    #[test]
    fn auth_is_the_public_key_of_auth_seed() {
        let (px, _) = crate::test_bip340_sign(&AUTH_SEED, &[0x07; 32], &[0u8; 32]);
        assert_eq!(px, AUTH);
    }

    // ── Block-body authentication: a proof of part of a block checks the body exactly as a proof of the whole block. ──

    /// The stream of one proof over `block` from `asm`, with the header and the transaction list replaced.
    fn with_body(asm: &GateAssembler, block: &Block, stop: Option<(u32, u32)>, header: &[u8], txs: &[Vec<u8>]) -> Vec<Item> {
        let mut a = asm.clone();
        let mut w = StreamWriter::new();
        let anchor = a.next_anchor();
        a.assemble_relay_until(&mut w, None, anchor, std::slice::from_ref(block), stop);
        let mut items = w.items;
        let at = items
            .windows(2)
            .position(|p| p[0] == Item::U32(block.txs.len() as u32) && p[1] == Item::Bytes(block.txs[0].clone()))
            .expect("the transaction list is in the stream");
        let mut list = vec![Item::U32(txs.len() as u32)];
        list.extend(txs.iter().map(|t| Item::Bytes(t.clone())));
        items.splice(at..at + 1 + block.txs.len(), list);
        let own = bitcoin::double_sha256(&block.header);
        for it in &mut items {
            if *it == Item::Bytes(block.header.clone()) {
                *it = Item::Bytes(header.to_vec());
            } else if *it == Item::Bytes(own.to_vec()) {
                // a stopped prior state names its block by hash
                *it = Item::Bytes(bitcoin::double_sha256(header).to_vec());
            }
        }
        items
    }

    /// Re-mines `header` over the txid root of `txs`.
    fn header_over(header: &[u8], txs: &[Vec<u8>]) -> Vec<u8> {
        let txids: Vec<[u8; 32]> = txs.iter().map(|t| bitcoin::double_sha256(&strip(t))).collect();
        let mut h = header.to_vec();
        h[36..68].copy_from_slice(&compute_merkle_root_checked(&txids).expect("root"));
        for nonce in 0u32..5_000_000 {
            h[76..80].copy_from_slice(&nonce.to_le_bytes());
            if bitcoin::verify_header_chain(&[&h[..]]).is_some() {
                return h;
            }
        }
        panic!("no PoW nonce");
    }

    /// The txid preimage of `t`, or `t` itself where it has none.
    fn strip(t: &[u8]) -> Vec<u8> {
        if t.len() > 5 && t[4] == 0 && t[5] == 1 {
            if let Some(inputs) = bitcoin::extract_inputs(t) {
                let mut out = t[..4].to_vec();
                let mut p = 6;
                let start = p;
                let int = |p: &mut usize| {
                    let (v, l) = match t[*p] {
                        0xfd => (u16::from_le_bytes([t[*p + 1], t[*p + 2]]) as usize, 3),
                        0xfe => (u32::from_le_bytes(t[*p + 1..*p + 5].try_into().unwrap()) as usize, 5),
                        b => (b as usize, 1),
                    };
                    *p += l;
                    v
                };
                assert_eq!(int(&mut p), inputs.len());
                for _ in 0..inputs.len() {
                    p += 36;
                    let s = int(&mut p);
                    p += s + 4;
                }
                let outs = int(&mut p);
                for _ in 0..outs {
                    p += 8;
                    let s = int(&mut p);
                    p += s;
                }
                out.extend_from_slice(&t[start..p]);
                out.extend_from_slice(&t[t.len() - 4..]);
                return out;
            }
        }
        t.to_vec()
    }

    /// Every body below, with the reason a whole-block proof refuses it. The first group is offered under the block's own
    /// header, the second under a header mined over the body itself.
    fn malformed_bodies(blk: &Block) -> Vec<(&'static str, Vec<u8>, Vec<Vec<u8>>, &'static str)> {
        let t = &blk.txs;
        let own = blk.header.clone();
        let incomplete = "provided txs are not the complete block";
        let mut out: Vec<(&'static str, Vec<u8>, Vec<Vec<u8>>, &'static str)> = Vec::new();
        let mut push_own = |name, txs: Vec<Vec<u8>>, why| out.push((name, own.clone(), txs, why));

        push_own("last transaction absent", t[..t.len() - 1].to_vec(), incomplete);
        push_own("middle transaction absent", [&t[..2], &t[3..]].concat(), incomplete);
        push_own("coinbase only", t[..1].to_vec(), incomplete);
        push_own("odd tail written twice", [t.clone(), vec![t[t.len() - 1].clone()]].concat(), incomplete);
        let mut swapped = t.clone();
        swapped.swap(2, 3);
        push_own("two transactions reordered", swapped, incomplete);
        push_own("an extra transaction", [t.clone(), vec![tx(&[([0x3b; 32], 0)], &[(546, p2tr(&AUTH))], None)]].concat(), incomplete);
        let id = |i: usize| bitcoin::compute_txid(&t[i]).unwrap();
        let node = [id(1), id(2)].concat();
        push_own("an inner node in place of two leaves", [vec![t[0].clone(), node], t[3..].to_vec()].concat(), "malformed tx in block");
        let root_children = {
            let h = |a: [u8; 32], b: [u8; 32]| bitcoin::double_sha256(&[a, b].concat());
            let l = h(h(id(0), id(1)), h(id(2), id(3)));
            let r = h(h(id(4), id(4)), h(id(4), id(4)));
            [l, r].concat()
        };
        push_own("the root's children as one leaf", vec![root_children], "malformed tx in block");
        let mut wit = t.clone();
        let n = wit[4].len();
        wit[4][n - 10] ^= 1;
        push_own("a later witness byte changed", wit, "witness commitment mismatch");
        let mut bare = t.clone();
        bare[4] = strip(&t[4]);
        push_own("a later witness removed", bare, "witness commitment mismatch");
        let mut cb_bare = t.clone();
        cb_bare[0] = strip(&t[0]);
        push_own("coinbase witness removed", cb_bare, "witness commitment mismatch");
        let mut reserved = t.clone();
        let n = reserved[0].len();
        reserved[0][n - 5] ^= 1;
        push_own("coinbase reserved value changed", reserved, "witness commitment mismatch");

        let mut mined = |name, txs: Vec<Vec<u8>>, why| out.push((name, header_over(&own, &txs), txs, why));
        let second = coinbase(9, &[]);
        mined("a second coinbase last", [t.clone(), vec![second.clone(), tx(&[([0x3c; 32], 0)], &[(546, p2tr(&AUTH))], None)]].concat(), "non-first coinbase in block");
        let mut mid = t.clone();
        mid[3] = second;
        mined("a second coinbase in the middle", mid, "non-first coinbase in block");
        let mut first = t.clone();
        first.swap(0, 1);
        mined("coinbase not first", first, "tx[0] is not a coinbase");
        let mut stale = t.clone();
        stale[0] = coinbase(102, &t[1..4]);
        mined("commitment over fewer transactions", stale, "witness commitment mismatch");
        let mut other = t.clone();
        other[0] = coinbase(102, &[t[1].clone(), t[3].clone(), t[2].clone(), t[4].clone()]);
        mined("commitment over another order", other, "witness commitment mismatch");
        mined("a 64-byte leaf that is no transaction", [t.clone(), vec![vec![0xee; 64]]].concat(), "malformed tx in block");
        out
    }

    #[test]
    fn the_helper_header_reproduces_the_blocks_own_root() {
        let (_, blk) = busy();
        assert_eq!(header_over(&blk.header, &blk.txs)[36..68], blk.header[36..68]);
        for t in &blk.txs {
            assert_eq!(bitcoin::double_sha256(&strip(t)), bitcoin::compute_txid(t).unwrap());
        }
    }

    #[test]
    fn a_whole_block_proof_refuses_each_malformed_body() {
        let (start, blk) = busy();
        replay_ok(with_body(&start, &blk, None, &blk.header, &blk.txs));
        for (name, header, txs, why) in malformed_bodies(&blk) {
            eprintln!("{name}");
            refused_with(with_body(&start, &blk, None, &header, &txs), why);
        }
    }

    #[test]
    fn a_first_part_refuses_each_malformed_body_wherever_it_stops() {
        let (start, blk) = busy();
        let bodies = malformed_bodies(&blk);
        for stop in stops_of(&blk) {
            replay_ok(with_body(&start, &blk, Some(stop), &blk.header, &blk.txs));
            for (name, header, txs, why) in &bodies {
                eprintln!("{stop:?} {name}");
                refused_with(with_body(&start, &blk, Some(stop), header, txs), why);
            }
        }
    }

    /// The stopped state is made to name each body's header, so the refusal is the resumed proof's own.
    #[test]
    fn a_later_part_refuses_each_malformed_body_wherever_it_resumes_and_stops() {
        let (start, blk) = busy();
        let bodies = malformed_bodies(&blk);
        let stops = stops_of(&blk);
        for (i, from) in stops.iter().enumerate() {
            let mut held = start.clone();
            proof(&mut held, std::slice::from_ref(&blk), Some(*from));
            for to in stops.get(i + 1).map(|s| Some(*s)).into_iter().chain([None]) {
                replay_ok(with_body(&held, &blk, to, &blk.header, &blk.txs));
                for (name, header, txs, why) in &bodies {
                    eprintln!("{from:?} {to:?} {name}");
                    refused_with(with_body(&held, &blk, to, header, txs), why);
                }
            }
        }
    }

    #[test]
    fn a_later_part_holds_the_block_to_the_transaction_count_it_stopped_with() {
        let (start, blk) = busy();
        for from in stops_of(&blk) {
            let mut held = start.clone();
            proof(&mut held, std::slice::from_ref(&blk), Some(from));
            let items = with_body(&held, &blk, None, &blk.header, &blk.txs);
            let own = bitcoin::double_sha256(&blk.header).to_vec();
            let at = items.windows(2).position(|p| p[0] == Item::Bytes(own.clone()) && p[1] == Item::U32(blk.txs.len() as u32)).unwrap() + 1;
            for n in [blk.txs.len() as u32 - 1, blk.txs.len() as u32 + 1] {
                let mut other = items.clone();
                other[at] = Item::U32(n);
                refused_with(other, "the transaction count it stopped with");
            }
        }
    }

    #[test]
    fn a_well_formed_64_byte_transaction_is_read_alike_whole_and_in_parts() {
        let (start, blk) = busy();
        let mut t64 = vec![0x02u8, 0, 0, 0, 0x01];
        t64.extend_from_slice(&[0x2e; 36]);
        t64.push(0x00);
        t64.extend_from_slice(&[0xff; 4]);
        t64.push(0x01);
        t64.extend_from_slice(&[0u8; 8]);
        t64.push(0x04);
        t64.extend_from_slice(&[0x51, 0x52, 0x53, 0x54]);
        t64.extend_from_slice(&[0u8; 4]);
        assert_eq!(t64.len(), 64);
        let mut others = blk.txs[1..].to_vec();
        others.insert(2, t64);
        let (with64, _) = block(blk.header[4..36].try_into().unwrap(), 102, others);
        let mut whole = start.clone();
        proof(&mut whole, std::slice::from_ref(&with64), None);
        for stop in stops_of(&with64) {
            let mut parts = start.clone();
            proof(&mut parts, std::slice::from_ref(&with64), Some(stop));
            proof(&mut parts, std::slice::from_ref(&with64), None);
            assert_eq!(parts.state.digest(), whole.state.digest(), "{stop:?}");
        }
    }

    fn replay_ok(items: Vec<Item>) {
        let mut r = StreamReader::new(items);
        run_relay(&mut r);
        r.finish();
    }

}
