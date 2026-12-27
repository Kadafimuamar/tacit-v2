//! `relay`: rebuild the mirror from the gate's start height, cut the next blocks into proof steps, write each step's
//! stream and public values, and check every written file through the relay guest's own function.
//!
//! What a step is. One step is one proof of the relay guest (`cxfer_core::gate_relay::run_relay`), one call of
//! `BridgeGate.attestReflection`. There are three kinds:
//!   blocks   whole blocks, ending on a block boundary. If the state was stopped inside a block, the step starts by
//!            finishing that block and may go on to later ones.
//!   partial  part of one block: it stops before input `vin` of transaction `tx` (`assemble_relay_until(.., stop)`).
//!   log      cross-out log entries only, no block (`assemble_log`).
//!
//! What cutting inside a block can and cannot do. Every proof that reads a block reads ALL of its transactions, whether
//! it stops inside the block or resumes inside it (`run_relay`: `let txs = read_each(n_tx, || io.bytes())`, before the
//! cursor is looked at). So a stop inside a block never makes a step's input smaller than the block itself: it only
//! leaves out the witnesses of what comes after the stop (the openings and set paths of pool notes spent there, the
//! envelopes' paths). It bounds a proof's work, not the size of the block it must carry.

use crate::blocks::{check_block, shown, BlockSource, Checked};
use crate::ethlog::LogFile;
use crate::stream::{self, ziren_input_bytes, ZIREN_INPUT_REGION_BYTES};
use crate::util::{guarded, hex, hex0x, sha256, write_atomic};
use cxfer_core::gate_mirror::{Block, GateAssembler};
use cxfer_core::gate_relay::run_relay;
use cxfer_core::gate_scan::CrossOutEntry;
use cxfer_core::gate_stream::{Item, StreamReader, StreamWriter};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

/// The gate a run is for, named after what the deploy takes (contracts/poolv2/script/DeployBridgeGate.s.sol).
pub struct Deployment {
    /// `block.chainid` of the gate's chain and the gate's address: `CHAIN_BINDING = keccak256(abi.encodePacked(chainid, gate))`.
    pub chain_id: u64,
    pub gate: [u8; 20],
    /// The Bitcoin height of `GATE_GENESIS_ANCHOR`: the argument of `GateScan::genesis_at`. The first block folded is the next one.
    pub genesis_height: u64,
    /// `GATE_GENESIS_ANCHOR` itself (the gate's first `lastReflectionBlockHash`), when given: the first block must name it.
    pub genesis_anchor: Option<[u8; 32]>,
    /// `GATE_GENESIS_DIGEST` (the gate's first `knownReflectionDigest`), when given: checked against the genesis state.
    pub genesis_digest: Option<[u8; 32]>,
}

/// Where the gate stands, so the mirror is rebuilt to the same state.
pub struct Resume {
    /// The Bitcoin height the gate last attested a whole block at (the genesis height before the first attestation).
    pub height: u64,
    /// The gate's `attestedCrossOutCount()`, when a prover took more of the log in than the blocks needed.
    pub attested_crossouts: Option<u64>,
    /// The gate's `knownReflectionDigest()`: the rebuilt state must have this digest.
    pub expect_digest: Option<[u8; 32]>,
}

pub struct Limits {
    /// The most bytes a step may take in the Ziren guest's input region.
    pub max_step_bytes: u64,
    /// The most transaction inputs a step may scan (a bound on one proof's work). A block with more is cut inside.
    pub max_step_inputs: Option<u64>,
    /// The most blocks a step may read.
    pub max_step_blocks: Option<u64>,
}

/// The default `--max-step-bytes`: 250,000,000 of the region's 268,369,920 bytes.
pub const DEFAULT_MAX_STEP_BYTES: u64 = 250_000_000;

/// Input-region bytes of one log entry in a stream: three 32-byte fields and two u64 (the entry), then the set insert
/// witness (three 32-byte fields, a u64, two 1024-byte paths).
pub const ENTRY_BYTES: u64 = 3 * 40 + 2 * 8 + 3 * 40 + 8 + 2 * 1032;

/// Input-region bytes of a step in which nothing touches the pool (no log entry beyond `entries`, no live note spent,
/// no envelope folded, an empty live-set witness): the gate id (8 + 28), the prior state (400, or 496 with a cursor),
/// the entry count (4), the entries, the anchor height and header count (12), the live-set witness (8), the stop flag
/// (4), and `blocks_plain` (`Checked::plain_bytes` of each block). The planner uses it to choose how many blocks to
/// try; the size that decides is always counted on the real stream.
pub fn plain_step_bytes(resumed: bool, entries: u64, blocks_plain: u64) -> u64 {
    36 + if resumed { 496 } else { 400 } + 4 + entries * ENTRY_BYTES + 12 + 8 + 4 + blocks_plain
}

/// The mirror, rebuilt, with what the tool itself needs to know beside it.
pub struct Mirror {
    pub asm: GateAssembler,
    /// The gate's log as the log file gave it (the assembler keeps its own copy).
    pub entries: Vec<CrossOutEntry>,
    pub complete_through_time: Option<u64>,
    /// The hash of the last block folded to its end (before any: the genesis anchor, when given).
    pub tip: Option<[u8; 32]>,
    pub rebuilt_blocks: u64,
    pub rebuild_seconds: f64,
}

impl Mirror {
    /// The cutoff the state holds after `blocks`, refused when the log file cannot vouch for every entry that old.
    fn need_log_through(&self, blocks: &[Block], last_height: u64) -> Result<u64, String> {
        let cutoff = self.asm.cutoff_after(blocks);
        if let Some(t) = self.complete_through_time {
            if cutoff >= t {
                return Err(format!(
                    "the cross-out log file is complete only for times below {t}, and block {last_height} admits entries through {cutoff}: \
                     read the log again (bridge-operator log) to a later Ethereum block"
                ));
            }
        }
        Ok(cutoff)
    }

    /// Log entries not yet taken in whose time is not later than `cutoff`.
    fn entries_needed(&self, cutoff: u64) -> u64 {
        (self.entries.partition_point(|e| e.time <= cutoff) as u64).saturating_sub(self.asm.state.crossout_count)
    }
}

/// Rebuilds the mirror by folding every block from the genesis height to `resume.height`, one block at a time, through
/// the assembler (the streams are thrown away). The state at a block boundary does not depend on how the blocks were
/// batched; it does depend on how much of the log was taken in, which `resume.attested_crossouts` settles.
pub fn rebuild(dep: &Deployment, src: &BlockSource, log: Option<&LogFile>, resume: &Resume) -> Result<Mirror, String> {
    if resume.height < dep.genesis_height {
        return Err(format!("the height to rebuild to ({}) is below --genesis-height {}", resume.height, dep.genesis_height));
    }
    let mut asm = GateAssembler::new(dep.chain_id, dep.gate, dep.genesis_height);
    let genesis = asm.state.digest();
    if let Some(d) = dep.genesis_digest {
        if d != genesis {
            return Err(format!(
                "--genesis-digest {} is not the genesis digest at height {} ({}): the height or the digest is not the gate's",
                hex0x(&d),
                dep.genesis_height,
                hex0x(&genesis)
            ));
        }
    }
    let entries: Vec<CrossOutEntry> = log.map(|l| l.entries.clone()).unwrap_or_default();
    for e in &entries {
        asm.record_crossout(*e);
    }
    let mut m =
        Mirror { asm, entries, complete_through_time: log.map(|l| l.complete_through_time), tip: dep.genesis_anchor, rebuilt_blocks: 0, rebuild_seconds: 0.0 };
    let t0 = Instant::now();
    for h in dep.genesis_height + 1..=resume.height {
        let b = src.block(h)?;
        let c = check_block(h, &b, m.tip.as_ref())?;
        let one = std::slice::from_ref(&b);
        m.need_log_through(one, h)?;
        let asm = &mut m.asm;
        guarded(&format!("block {h}: the assembler refused it"), || asm.assemble_relay(&mut StreamWriter::new(), h, one))?;
        m.tip = Some(c.hash);
        m.rebuilt_blocks += 1;
    }
    m.rebuild_seconds = t0.elapsed().as_secs_f64();
    if let Some(n) = resume.attested_crossouts {
        let have = m.asm.state.crossout_count;
        if n < have {
            return Err(format!(
                "the gate attests {n} cross-outs, but the blocks through {} already take in {have}: the log file or the blocks are not the gate's",
                resume.height
            ));
        }
        if n > have {
            if n > m.entries.len() as u64 {
                return Err(format!("the log file holds {} entries, fewer than the {n} the gate attests", m.entries.len()));
            }
            let asm = &mut m.asm;
            guarded("taking in the log", || asm.assemble_log(&mut StreamWriter::new(), n))?;
        }
    }
    if let Some(d) = resume.expect_digest {
        let got = m.asm.state.digest();
        if got != d {
            return Err(format!(
                "the rebuilt state at height {} has digest {}, not the expected {}: the blocks, the log, the heights or \
                 the count of cross-outs taken in are not the gate's (nothing was written)",
                resume.height,
                hex0x(&got),
                hex0x(&d)
            ));
        }
    }
    Ok(m)
}

/// The eleven words of `BridgeGate.ReflectionPV`.
#[derive(Clone, Debug)]
pub struct Pv {
    pub chain_binding: [u8; 32],
    pub prior_digest: [u8; 32],
    pub new_digest: [u8; 32],
    pub prev_hash: [u8; 32],
    pub tip_hash: [u8; 32],
    pub height: u64,
    pub pool_root: [u8; 32],
    pub burn_root: [u8; 32],
    pub crossout_count: u64,
    pub crossout_hash: [u8; 32],
    pub cutoff: u64,
}

pub fn parse_pv(pv: &[u8]) -> Result<Pv, String> {
    if pv.len() != 11 * 32 {
        return Err(format!("the relay's public values are {} bytes, expected 352", pv.len()));
    }
    let w = |i: usize| -> [u8; 32] { pv[32 * i..32 * i + 32].try_into().unwrap() };
    let n = |i: usize| -> Result<u64, String> {
        let x = w(i);
        if x[..24] != [0u8; 24] {
            return Err(format!("public value word {i} does not fit 64 bits"));
        }
        Ok(u64::from_be_bytes(x[24..].try_into().unwrap()))
    };
    Ok(Pv {
        chain_binding: w(0),
        prior_digest: w(1),
        new_digest: w(2),
        prev_hash: w(3),
        tip_hash: w(4),
        height: n(5)?,
        pool_root: w(6),
        burn_root: w(7),
        crossout_count: n(8)?,
        crossout_hash: w(9),
        cutoff: n(10)?,
    })
}

/// The part of `BridgeGate.attestReflection` that depends only on the order proofs arrive in: the chain binding, the
/// digest a proof starts from (`knownReflectionDigest`, or a digest `partialBase` records against it), what a proof
/// that does not end on a block boundary leaves behind, and the previous-block link of one that does. The anchor, the
/// relay heights, the log checks against the gate's storage and the clock are the chain's and are not modelled.
#[derive(Clone)]
pub struct GateModel {
    pub known: [u8; 32],
    pub last_tip: Option<[u8; 32]>,
    partial_base: HashMap<[u8; 32], [u8; 32]>,
}

impl GateModel {
    pub fn new(known: [u8; 32], last_tip: Option<[u8; 32]>) -> Self {
        Self { known, last_tip, partial_base: HashMap::new() }
    }

    /// Takes one proof's public values as the gate would. Returns which of the two the prior digest was.
    pub fn take(&mut self, chain_binding: &[u8; 32], r: &Pv) -> Result<&'static str, String> {
        const Z: [u8; 32] = [0u8; 32];
        if r.chain_binding != *chain_binding {
            return Err("the gate would revert ChainMismatch".into());
        }
        let from = if r.prior_digest == self.known {
            "knownReflectionDigest"
        } else if self.partial_base.get(&r.prior_digest) == Some(&self.known) {
            "partialBase"
        } else {
            return Err("the gate would revert StaleReflectionDigest: the step starts from a digest the gate does not hold".into());
        };
        if r.new_digest == Z {
            return Err("the gate would revert StaleReflectionDigest: zero new digest".into());
        }
        if r.pool_root == Z {
            self.partial_base.insert(r.new_digest, self.known);
            return Ok(from);
        }
        if r.tip_hash == r.prev_hash {
            return Err("the gate would revert EmptyBatch".into());
        }
        if r.burn_root == Z {
            return Err("the gate would revert ZeroRoot".into());
        }
        if self.last_tip.is_some_and(|t| t != r.prev_hash) {
            return Err("the gate would revert UnanchoredReflection: the step does not start after the last attested block".into());
        }
        self.last_tip = Some(r.tip_hash);
        self.known = r.new_digest;
        Ok(from)
    }
}

/// Reads a relay stream file back from disk and runs it through the function the relay guests run. Returns what the
/// guest commits; a stream the guest aborts on, or does not read to its end, is an error.
pub fn replay_relay_file(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let items = stream::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    guarded("the guest logic (run_relay) refused the stream", move || {
        let mut r = StreamReader::new(items);
        let pv = run_relay(&mut r);
        r.finish();
        pv
    })
}

/// The blocks ahead of the mirror that are loaded and checked: index 0 is the block the state is stopped in, or the next one.
struct Window {
    blocks: Vec<Block>,
    meta: Vec<Checked>,
    first_height: u64,
    next: u64,
    to_height: u64,
    last_hash: Option<[u8; 32]>,
    /// Why no further block could be loaded. Reported once the blocks before it have their step.
    deferred: Option<String>,
}

impl Window {
    fn load_one(&mut self, src: &BlockSource) -> Result<(), String> {
        let h = self.next;
        let b = src.block(h)?;
        let c = check_block(h, &b, self.last_hash.as_ref())?;
        if self.blocks.is_empty() {
            self.first_height = h;
        }
        self.last_hash = Some(c.hash);
        self.blocks.push(b);
        self.meta.push(c);
        self.next += 1;
        Ok(())
    }

    /// Loads up to index `i`. False when there is no such block: the target is reached, or a block is bad.
    fn ensure(&mut self, i: usize, src: &BlockSource) -> bool {
        while self.blocks.len() <= i {
            if self.next > self.to_height || self.deferred.is_some() {
                return false;
            }
            if let Err(e) = self.load_one(src) {
                self.deferred = Some(e);
                return false;
            }
        }
        true
    }

    fn drain(&mut self, k: usize) {
        self.blocks.drain(..k);
        self.meta.drain(..k);
        self.first_height += k as u64;
    }
}

/// One step, assembled on a copy of the mirror and not yet written.
struct Planned {
    trial: GateAssembler,
    items: Vec<Item>,
    pv: Vec<u8>,
    kind: &'static str,
    blocks_read: usize,
    blocks_finished: usize,
    first_height: u64,
    last_height: u64,
    resumed_at: Option<(u32, u32)>,
    stop: Option<(u32, u32)>,
    inputs_scanned: u64,
    transactions: u64,
    block_bytes: u64,
    fold_seconds: f64,
    assemblies: u32,
}

fn inputs_before(inputs: &[u32], at: (u32, u32)) -> u64 {
    inputs[..at.0 as usize].iter().map(|n| *n as u64).sum::<u64>() + at.1 as u64
}

/// Every place a proof of a block may stop, in scan order, with the inputs scanned from the block's start to reach it:
/// before input `vin` of transaction `tx`, or (`vin` = the input count) after its last input and before its envelope.
/// Only places ahead of `from` (the cursor), or ahead of the block's start.
pub fn stops_after(inputs: &[u32], from: Option<(u32, u32)>) -> Vec<((u32, u32), u64)> {
    let mut out = Vec::new();
    let mut before = 0u64;
    for (t, n) in inputs.iter().enumerate() {
        for v in 0..=*n {
            let p = (t as u32, v);
            if from.map_or(p != (0, 0), |f| p > f) {
                out.push((p, before + v as u64));
            }
        }
        before += *n as u64;
    }
    out
}

type Trial = (GateAssembler, Vec<Item>, Vec<u8>, f64, u64);

/// Assembles `blocks` (to their end, or to `stop` inside the only one) on a copy of the mirror.
fn trial(m: &Mirror, blocks: &[Block], stop: Option<(u32, u32)>) -> Result<Trial, String> {
    let mut t = m.asm.clone();
    let mut w = StreamWriter::new();
    let anchor = t.next_anchor();
    let t0 = Instant::now();
    let pv = guarded("the assembler refused the step", || t.assemble_relay_until(&mut w, None, anchor, blocks, stop))?;
    let secs = t0.elapsed().as_secs_f64();
    let size = ziren_input_bytes(&w.items);
    Ok((t, w.items, pv, secs, size))
}

/// A step that stops inside the window's first block: at the furthest of `stops` whose stream fits the byte limit.
fn cut_inside(m: &Mirror, win: &Window, stops: &[((u32, u32), u64)], lim: &Limits, cursor: Option<(u32, u32)>) -> Result<Planned, String> {
    let one = &win.blocks[..1];
    let h = win.first_height;
    if stops.is_empty() {
        return Err(format!(
            "block {h}: all that is left of it is the last transaction's envelope, which one proof must fold whole, and it does \
             not fit a step of {} bytes: raise --max-step-bytes",
            lim.max_step_bytes
        ));
    }
    m.need_log_through(one, h)?;
    let done = cursor.map_or(0, |c| inputs_before(&win.meta[0].inputs, c));
    let last = stops.len() - 1;
    let mut assemblies = 1;
    let mut at = last;
    let mut best = trial(m, one, Some(stops[last].0))?;
    if best.4 > lim.max_step_bytes {
        let first = trial(m, one, Some(stops[0].0))?;
        assemblies += 1;
        if first.4 > lim.max_step_bytes {
            return Err(format!(
                "block {h} does not fit a step of {} bytes: a step that stops at the first place it can ({:?}) still takes {} bytes \
                 of the guest's input region, because every proof that reads a block carries all of its transactions ({} bytes \
                 here). Stopping inside a block cannot make it smaller: raise --max-step-bytes to at least {}",
                lim.max_step_bytes, stops[0].0, first.4, win.meta[0].plain_bytes, first.4
            ));
        }
        // the size never falls as the stop moves on: `lo` fits, `hi` does not
        let (mut lo, mut hi) = (0usize, last);
        (best, at) = (first, 0);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let p = trial(m, one, Some(stops[mid].0))?;
            assemblies += 1;
            if p.4 <= lim.max_step_bytes {
                (lo, best, at) = (mid, p, mid);
            } else {
                hi = mid;
            }
        }
    }
    let (folded, items, pv, fold_seconds, _) = best;
    Ok(Planned {
        trial: folded,
        items,
        pv,
        kind: "partial",
        blocks_read: 1,
        blocks_finished: 0,
        first_height: h,
        last_height: h,
        resumed_at: cursor,
        stop: Some(stops[at].0),
        inputs_scanned: stops[at].1 - done,
        transactions: win.blocks[0].txs.len() as u64,
        block_bytes: win.meta[0].raw_bytes,
        fold_seconds,
        assemblies,
    })
}

/// Chooses and assembles the next step. The window holds at least its first block.
fn plan_step(m: &Mirror, win: &mut Window, src: &BlockSource, lim: &Limits) -> Result<Planned, String> {
    let cursor = m.asm.state.cursor.map(|c| (c.tx, c.vin));
    let h0 = win.first_height;
    let total = |c: &Checked| c.inputs.iter().map(|n| *n as u64).sum::<u64>();
    let remaining = total(&win.meta[0]) - cursor.map_or(0, |c| inputs_before(&win.meta[0].inputs, c));

    // A log backlog that does not fit a step beside the first block is taken in first, by steps that read no block.
    if cursor.is_none() {
        let cutoff = m.need_log_through(&win.blocks[..1], h0)?;
        let need = m.entries_needed(cutoff);
        if need > 0 && plain_step_bytes(false, need, win.meta[0].plain_bytes) > lim.max_step_bytes {
            let room = lim.max_step_bytes.saturating_sub(plain_step_bytes(false, 0, 0)) / ENTRY_BYTES;
            if room == 0 {
                return Err(format!("--max-step-bytes {} is too small for one cross-out log entry ({ENTRY_BYTES} bytes and the state)", lim.max_step_bytes));
            }
            let upto = m.asm.state.crossout_count + need.min(room);
            let mut t = m.asm.clone();
            let mut w = StreamWriter::new();
            let t0 = Instant::now();
            let pv = guarded("the assembler refused the log step", || t.assemble_log(&mut w, upto))?;
            return Ok(Planned {
                trial: t,
                items: w.items,
                pv,
                kind: "log",
                blocks_read: 0,
                blocks_finished: 0,
                first_height: h0,
                last_height: h0,
                resumed_at: None,
                stop: None,
                inputs_scanned: 0,
                transactions: 0,
                block_bytes: 0,
                fold_seconds: t0.elapsed().as_secs_f64(),
                assemblies: 1,
            });
        }
    }

    // The input budget cuts inside the first block.
    if let Some(n) = lim.max_step_inputs {
        if remaining > n {
            let stops = stops_after(&win.meta[0].inputs, cursor);
            let done = cursor.map_or(0, |c| inputs_before(&win.meta[0].inputs, c));
            // the furthest stop within the budget (the first stop scans at most one input, so there is one)
            let within = stops.partition_point(|(_, scanned)| *scanned <= done + n);
            return cut_inside(m, win, &stops[..within], lim, cursor);
        }
    }

    // Whole blocks: as many as the limits allow, by the size they take when nothing touches the pool.
    let mut k = 1usize;
    let mut inputs = remaining;
    let mut plain = win.meta[0].plain_bytes;
    loop {
        if lim.max_step_blocks.is_some_and(|most| k as u64 >= most) || !win.ensure(k, src) {
            break;
        }
        let more = inputs + total(&win.meta[k]);
        let need = m.entries_needed(m.asm.cutoff_after(&win.blocks[..=k]));
        if lim.max_step_inputs.is_some_and(|n| more > n)
            || plain_step_bytes(cursor.is_some(), need, plain + win.meta[k].plain_bytes) > lim.max_step_bytes
        {
            break;
        }
        inputs = more;
        plain += win.meta[k].plain_bytes;
        k += 1;
    }
    let mut assemblies = 0;
    loop {
        m.need_log_through(&win.blocks[..k], h0 + k as u64 - 1)?;
        let (folded, items, pv, fold_seconds, size) = trial(m, &win.blocks[..k], None)?;
        assemblies += 1;
        if size <= lim.max_step_bytes {
            return Ok(Planned {
                trial: folded,
                items,
                pv,
                kind: "blocks",
                blocks_read: k,
                blocks_finished: k,
                first_height: h0,
                last_height: h0 + k as u64 - 1,
                resumed_at: cursor,
                stop: None,
                inputs_scanned: remaining + win.meta[1..k].iter().map(total).sum::<u64>(),
                transactions: win.blocks[..k].iter().map(|b| b.txs.len() as u64).sum(),
                block_bytes: win.meta[..k].iter().map(|c| c.raw_bytes).sum(),
                fold_seconds,
                assemblies,
            });
        }
        if k > 1 {
            // witnesses took more than the plain size: fewer blocks, in proportion
            k = ((k as u128 * lim.max_step_bytes as u128 / size as u128) as usize).clamp(1, k - 1);
            continue;
        }
        // What is left of one block does not fit: stop inside it, as far in as fits.
        let stops = stops_after(&win.meta[0].inputs, cursor);
        let mut p = cut_inside(m, win, &stops, lim, cursor)?;
        p.assemblies += assemblies;
        return Ok(p);
    }
}

fn pair(p: Option<(u32, u32)>) -> Value {
    p.map_or(Value::Null, |(t, v)| json!([t, v]))
}

/// What a step reads, for the progress line.
fn span(p: &Planned) -> String {
    if p.blocks_read == 0 {
        return format!("no block (log entries, before block {})", p.first_height);
    }
    let place = |(t, v): (u32, u32)| format!("transaction {t} input {v}");
    let mut s = if p.first_height == p.last_height { format!("block {}", p.first_height) } else { format!("blocks {}..{}", p.first_height, p.last_height) };
    if let Some(c) = p.resumed_at {
        s += &format!(", resumed at {}", place(c));
    }
    if let Some(c) = p.stop {
        s += &format!(", stopped before {}", place(c));
    }
    s
}

/// Writes one step: the stream under a temporary name, read back from disk and replayed through `run_relay`; only a
/// stream whose committed bytes are the predicted ones gets its final name and its `pv.hex`.
fn write_step(out: &Path, n: usize, p: &Planned, prior_digest: &[u8; 32], new_digest: &[u8; 32], gate: &mut GateModel, cb: &[u8; 32]) -> Result<Value, String> {
    let r = parse_pv(&p.pv)?;
    if r.prior_digest != *prior_digest || r.new_digest != *new_digest {
        return Err(format!("step {n}: the predicted public values do not chain the mirror's digests"));
    }
    let known_before = gate.known;
    let mut after = gate.clone();
    let from = after.take(cb, &r).map_err(|e| format!("step {n}: {e}"))?;
    let size = ziren_input_bytes(&p.items);
    if size > ZIREN_INPUT_REGION_BYTES {
        return Err(format!("step {n} takes {size} bytes of the Ziren guest's input region, over its {ZIREN_INPUT_REGION_BYTES}"));
    }
    let bytes = stream::encode(&p.items)?;
    let name = format!("step-{n:04}.relay.stream");
    let pv_name = format!("step-{n:04}.pv.hex");
    let tmp = out.join(format!("{name}.tmp"));
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    let t0 = Instant::now();
    let checked = replay_relay_file(&tmp).and_then(|got| {
        if got == p.pv {
            Ok(())
        } else {
            Err(format!("the guest logic commits {} for the written stream, the assembler predicted {}", hex(&got), hex(&p.pv)))
        }
    });
    let replay_seconds = t0.elapsed().as_secs_f64();
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("step {n} failed its replay check and was not written: {e}"));
    }
    std::fs::rename(&tmp, out.join(&name)).map_err(|e| format!("rename {}: {e}", tmp.display()))?;
    write_atomic(&out.join(&pv_name), format!("{}\n", hex(&p.pv)).as_bytes())?;
    *gate = after;
    Ok(json!({
        "step": n,
        "kind": p.kind,
        "stream": name,
        "pv": pv_name,
        "first_height": (p.blocks_read > 0).then_some(p.first_height),
        "last_height": (p.blocks_read > 0).then_some(p.last_height),
        "blocks_read": p.blocks_read,
        "blocks_finished": p.blocks_finished,
        "resumed_at": pair(p.resumed_at),
        "stop": pair(p.stop),
        "transactions_carried": p.transactions,
        "inputs_scanned": p.inputs_scanned,
        "block_bytes": p.block_bytes,
        "items": p.items.len(),
        "stream_bytes": bytes.len(),
        "stream_sha256": hex(&sha256(&bytes)),
        "ziren_input_bytes": size,
        "public_values_sha256": hex(&sha256(&p.pv)),
        "public_values": {
            "priorDigest": hex0x(&r.prior_digest),
            "newDigest": hex0x(&r.new_digest),
            "bitcoinPrevHash": hex0x(&r.prev_hash),
            "bitcoinTipHash": hex0x(&r.tip_hash),
            "bitcoinHeight": r.height,
            "bitcoinPoolRoot": hex0x(&r.pool_root),
            "bitcoinBurnRoot": hex0x(&r.burn_root),
            "crossOutCount": r.crossout_count,
            "crossOutHash": hex0x(&r.crossout_hash),
            "crossOutCutoff": r.cutoff,
        },
        "gate": {
            "ends_on_block_boundary": r.pool_root != [0u8; 32],
            "prior_digest_is": from,
            "needs_knownReflectionDigest": hex0x(&known_before),
        },
        "fold_seconds": p.fold_seconds,
        "replay_check_seconds": replay_seconds,
        "assemblies": p.assemblies,
    }))
}

/// Emits the steps that take the mirror from where it stands through `to_height` into `out`, with `manifest.json`
/// (rewritten after every step). On an error the steps already written stay, the manifest says why it stopped, and
/// no file is left for the step that failed.
pub fn emit(dep: &Deployment, src: &BlockSource, m: &mut Mirror, to_height: u64, lim: &Limits, out: &Path) -> Result<Value, String> {
    std::fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    let taken = std::fs::read_dir(out).map_err(|e| format!("read {}: {e}", out.display()))?.filter_map(|e| e.ok()).any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n == "manifest.json" || n.starts_with("step-")
    });
    if taken {
        return Err(format!("{} already holds a run (manifest.json or step files): give an empty directory", out.display()));
    }
    if lim.max_step_inputs == Some(0) || lim.max_step_blocks == Some(0) {
        return Err("--max-step-inputs and --max-step-blocks must be at least 1".into());
    }
    let resume_height = m.asm.state.height;
    if to_height < resume_height {
        return Err(format!("--to-height {to_height} is below the height the state stands at ({resume_height})"));
    }
    let resume_digest = m.asm.state.digest();
    let cb = m.asm.chain_binding;
    let head = json!({
        "tool": "bridge-operator relay",
        "gate_chain_id": dep.chain_id,
        "gate_address": hex0x(&dep.gate),
        "chain_binding": hex0x(&cb),
        "genesis_height": dep.genesis_height,
        "genesis_digest": hex0x(&GateAssembler::new(dep.chain_id, dep.gate, dep.genesis_height).state.digest()),
        "genesis_anchor": dep.genesis_anchor.map(|a| hex0x(&a)),
        "resume_height": resume_height,
        "resume_digest": hex0x(&resume_digest),
        "resume_block_hash": m.tip.map(|t| hex0x(&t)),
        "resume_cross_out_count": m.asm.state.crossout_count,
        "target_height": to_height,
        "limits": {
            "max_step_bytes": lim.max_step_bytes,
            "max_step_inputs": lim.max_step_inputs,
            "max_step_blocks": lim.max_step_blocks,
            "ziren_input_region_bytes": ZIREN_INPUT_REGION_BYTES,
        },
        "log": m.complete_through_time.map(|t| json!({ "entries": m.entries.len(), "complete_through_time": t })),
        "rebuild": { "blocks": m.rebuilt_blocks, "seconds": m.rebuild_seconds },
    });
    let mut steps: Vec<Value> = Vec::new();
    let mut gate = GateModel::new(resume_digest, m.tip);
    let mut win = Window { blocks: Vec::new(), meta: Vec::new(), first_height: resume_height + 1, next: resume_height + 1, to_height, last_hash: m.tip, deferred: None };

    let outcome = loop {
        if win.blocks.is_empty() {
            if let Some(e) = win.deferred.take() {
                break Err(e);
            }
            if win.next > to_height {
                break Ok(());
            }
            if let Err(e) = win.load_one(src) {
                break Err(e);
            }
        }
        let mut p = match plan_step(m, &mut win, src, lim) {
            Ok(p) => p,
            Err(e) => break Err(e),
        };
        let prior = m.asm.state.digest();
        let new = p.trial.state.digest();
        let n = steps.len() + 1;
        let rec = match write_step(out, n, &p, &prior, &new, &mut gate, &cb) {
            Ok(rec) => rec,
            Err(e) => break Err(e),
        };
        println!(
            "step {n:04} {:7} {}: {} items, {} bytes in the input region of {}, fold {:.3} s, replay check {:.3} s, public values match",
            p.kind, span(&p), p.items.len(), rec["ziren_input_bytes"], ZIREN_INPUT_REGION_BYTES, p.fold_seconds,
            rec["replay_check_seconds"].as_f64().unwrap_or(0.0)
        );
        if p.blocks_finished > 0 {
            m.tip = Some(win.meta[p.blocks_finished - 1].hash);
            win.drain(p.blocks_finished);
        }
        m.asm = p.trial;
        steps.push(rec);
        if let Err(e) = write_manifest(out, &head, &steps, m, false, None) {
            break Err(e);
        }
    };
    let stopped = outcome.as_ref().err().cloned();
    let manifest = write_manifest(out, &head, &steps, m, stopped.is_none(), stopped.as_deref())?;
    outcome.map(|()| manifest)
}

fn write_manifest(out: &Path, head: &Value, steps: &[Value], m: &mut Mirror, complete: bool, stopped: Option<&str>) -> Result<Value, String> {
    let mut v = head.clone();
    let o = v.as_object_mut().expect("an object");
    o.insert("complete".into(), json!(complete));
    o.insert("stopped".into(), json!(stopped));
    o.insert(
        "end".into(),
        json!({
            "height": m.asm.state.height,
            "digest": hex0x(&m.asm.state.digest()),
            "inside_a_block": m.asm.state.cursor.is_some(),
            "last_whole_block_hash": m.tip.map(|t| hex0x(&t)),
            "last_whole_block_hash_as_explorers_print_it": m.tip.map(|t| shown(&t)),
            "cross_out_count": m.asm.state.crossout_count,
        }),
    );
    o.insert("steps".into(), json!(steps));
    write_atomic(&out.join("manifest.json"), format!("{}\n", serde_json::to_string_pretty(&v).unwrap()).as_bytes())?;
    Ok(v)
}
