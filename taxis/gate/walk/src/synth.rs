//! A small signed chain for the tests of the handoff (`handoff.rs`). No real chain has had a sync period without
//! finality, so these tests sign one of their own:
//!
//! * committees of 512 keys whose secrets the test holds (member `i` of committee `n` has the secret `1000 n + i + 1`),
//!   so the signature of any set of members is the sum of their secrets times the hashed message;
//! * headers whose state root and body root are Merkle trees made here around the few leaves a light client opens
//!   (the finalized root, the sync committees, the execution payload, `fork`), each at the place helios 0.12.1 reads
//!   it (`proof.rs`), with made-up hashes everywhere else;
//! * signatures under the build's real domain: `chain::GENESIS_ROOT` and the version `schedule` gives for the slot.
//!
//! Every update is put together as the JSON a beacon node serves and read back as the host reads it, so helios checks
//! this chain exactly as it checks the real one. Nothing here is taken on trust by a test: an update that is wrong in
//! any part is refused by helios, and the tests show that too.
use alloy_primitives::{hex, B256};
use bls12_381::{
    hash_to_curve::{ExpandMsgXmd, HashToCurve},
    G1Affine, G1Projective, G2Affine, G2Projective, Scalar,
};
use helios_consensus_core::types::{
    BeaconBlockHeader, Bootstrap, ExecutionPayloadHeader, ExecutionPayloadHeaderDeneb, FinalityUpdate, LightClientHeader,
    OptimisticUpdate, SyncCommittee, Update,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use taxis_gate_core::{fork_root, Gloas, FORK_DEPTH, FORK_INDEX};
use tree_hash::TreeHash;

use crate::shared::{chain, schedule, ForkWitness, S};

const FILL: &[u8] = b"taxis-gate-walk/synthetic";
/// the ciphersuite Ethereum signs with
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const MEMBERS: usize = 512;

fn sha(a: &[u8], b: &[u8]) -> B256 {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    B256::from_slice(&h.finalize())
}

/// a made-up hash for `n`: a state root with nothing a test opens, a sibling
pub fn any(n: u64) -> B256 {
    sha(FILL, &n.to_le_bytes())
}

/// node `index` of depth `depth`, as a generalized index (the root is 1, the children of `g` are `2g` and `2g + 1`)
const fn node(index: u64, depth: u32) -> u64 {
    (1 << depth) + index
}

fn depth(g: u64) -> u32 {
    63 - g.leading_zeros()
}

/// whether node `x` lies under node `g`
fn under(x: u64, g: u64) -> bool {
    depth(x) > depth(g) && x >> (depth(x) - depth(g)) == g
}

/// A Merkle tree in which only the nodes named are chosen; every subtree that holds none of them is one made-up hash.
struct Tree(Vec<(u64, B256)>);

impl Tree {
    fn new(chosen: Vec<(u64, B256)>) -> Self {
        for (g, _) in &chosen {
            assert!(!chosen.iter().any(|(x, _)| under(*x, *g)), "a chosen node lies under another");
        }
        Self(chosen)
    }

    fn at(&self, g: u64) -> B256 {
        if let Some((_, chosen)) = self.0.iter().find(|(x, _)| *x == g) {
            return *chosen;
        }
        if !self.0.iter().any(|(x, _)| under(*x, g)) {
            return any(g);
        }
        sha(self.at(2 * g).as_slice(), self.at(2 * g + 1).as_slice())
    }

    fn root(&self) -> B256 {
        self.at(1)
    }

    /// the siblings from node `g` up to the root, the lowest first: an SSZ Merkle branch
    fn branch(&self, g: u64) -> Vec<B256> {
        let mut out = Vec::new();
        let mut x = g;
        while x > 1 {
            out.push(self.at(x ^ 1));
            x >>= 1;
        }
        out
    }
}

/// The layout a header and its state are read in: the one before Gloas (from Electra on) or Gloas's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Era {
    Earlier,
    Gloas,
}

impl Era {
    /// where a state keeps the finalized root, and the current and the next sync committee (helios `proof.rs`)
    fn finalized(self) -> u64 {
        match self {
            Era::Earlier => node(41, 7),
            Era::Gloas => node(223, 9),
        }
    }
    fn current(self) -> u64 {
        match self {
            Era::Earlier => node(22, 6),
            Era::Gloas => node(897, 11),
        }
    }
    fn next(self) -> u64 {
        match self {
            Era::Earlier => node(23, 6),
            Era::Gloas => node(898, 11),
        }
    }
}

fn beacon(slot: u64, state: B256, body: B256) -> BeaconBlockHeader {
    BeaconBlockHeader { slot, proposer_index: slot % 1000, parent_root: sha(b"parent", &slot.to_le_bytes()), state_root: state, body_root: body }
}

fn read<T: serde::de::DeserializeOwned>(what: &str, v: Value) -> T {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// A light-client header at `slot` with `state` as its state root, as a node serves it in `era`: before Gloas with
/// its execution payload header (node 9 of depth 4 of the body), in Gloas with the execution block's hash (node 808
/// of depth 11).
pub fn header(era: Era, slot: u64, state: B256) -> LightClientHeader {
    let v = match era {
        Era::Earlier => {
            let execution = ExecutionPayloadHeader::Deneb(ExecutionPayloadHeaderDeneb {
                block_number: slot,
                state_root: sha(b"execution state", &slot.to_le_bytes()),
                ..Default::default()
            });
            let body = Tree::new(vec![(node(9, 4), execution.tree_hash_root())]);
            json!({ "beacon": beacon(slot, state, body.root()), "execution": execution, "execution_branch": body.branch(node(9, 4)) })
        }
        Era::Gloas => {
            let hash = sha(b"execution block", &slot.to_le_bytes());
            let body = Tree::new(vec![(node(808, 11), hash)]);
            json!({ "beacon": beacon(slot, state, body.root()), "execution_block_hash": hash, "execution_branch": body.branch(node(808, 11)) })
        }
    };
    read("a header", v)
}

/// A header from before Gloas as a node serves it inside a Gloas update: the Gloas container, with the block hash
/// proven where the body kept it then (node 300 of depth 9) under two zero hashes. Only the build that pins no Gloas
/// has a chain that crosses into it.
#[cfg(feature = "mainnet")]
pub fn upgraded(slot: u64, state: B256) -> LightClientHeader {
    let hash = sha(b"execution block", &slot.to_le_bytes());
    let body = Tree::new(vec![(node(300, 9), hash)]);
    let mut branch = vec![B256::ZERO; 2];
    branch.extend(body.branch(node(300, 9)));
    read("an upgraded header", json!({ "beacon": beacon(slot, state, body.root()), "execution_block_hash": hash, "execution_branch": branch }))
}

/// the header a node sends in place of a finalized header it does not have: every field zero
fn zero_header(era: Era) -> Value {
    match era {
        Era::Earlier => json!({
            "beacon": BeaconBlockHeader::default(),
            "execution": ExecutionPayloadHeader::Deneb(ExecutionPayloadHeaderDeneb::default()),
            "execution_branch": vec![B256::ZERO; 4],
        }),
        Era::Gloas => json!({ "beacon": BeaconBlockHeader::default(), "execution_block_hash": B256::ZERO, "execution_branch": vec![B256::ZERO; 11] }),
    }
}

/// A sync committee whose secrets the test holds.
pub struct Committee {
    /// the first member's secret; member `i` holds `first + i`
    first: u64,
    pub keys: SyncCommittee<S>,
}

impl Committee {
    /// committee `n`: member `i` holds the secret `1000 n + i + 1`, so two committees share no key
    pub fn new(n: u64) -> Self {
        let first = 1000 * n + 1;
        let g = G1Projective::generator();
        let mut points = Vec::with_capacity(MEMBERS);
        let mut p = g * Scalar::from(first);
        for _ in 0..MEMBERS {
            points.push(p);
            p += g;
        }
        let mut affine = vec![G1Affine::identity(); MEMBERS];
        G1Projective::batch_normalize(&points, &mut affine);
        let all: u64 = (0..MEMBERS as u64).map(|i| first + i).sum();
        let key = |p: &G1Affine| hex::encode_prefixed(p.to_compressed());
        let keys = read(
            "a committee",
            json!({ "pubkeys": affine.iter().map(key).collect::<Vec<_>>(), "aggregate_pubkey": key(&G1Affine::from(g * Scalar::from(all))) }),
        );
        Self { first, keys }
    }

    pub fn root(&self) -> B256 {
        self.keys.tree_hash_root()
    }

    /// The sync aggregate of the first `signed` members over `header`, under `version`: their bits, and the sum of
    /// their secrets times the message hashed to the curve.
    fn sign(&self, signed: usize, header: &BeaconBlockHeader, version: [u8; 4]) -> Value {
        assert!(signed <= MEMBERS);
        let mut bits = [0u8; MEMBERS / 8];
        for i in 0..signed {
            bits[i / 8] |= 1 << (i % 8);
        }
        let secret: u64 = (0..signed as u64).map(|i| self.first + i).sum();
        let message = signing_root(header.tree_hash_root(), version);
        let point = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(message.as_slice(), DST);
        let signature = G2Affine::from(point * Scalar::from(secret)).to_compressed();
        json!({ "sync_committee_bits": hex::encode_prefixed(bits), "sync_committee_signature": hex::encode_prefixed(signature) })
    }
}

/// What a sync committee signs for a header: the signing root of the header's root under the sync-committee domain
/// (type 7) of `version` and this build's genesis validators root. Written out by hand, apart from helios.
fn signing_root(header: B256, version: [u8; 4]) -> B256 {
    let mut chunk = [0u8; 32];
    chunk[..4].copy_from_slice(&version);
    let fork_data = sha(&chunk, chain::GENESIS_ROOT.as_slice());
    let mut domain = [0u8; 32];
    domain[0] = 7;
    domain[4..].copy_from_slice(&fork_data[..28]);
    sha(header.as_slice(), &domain)
}

/// The version a committee signs under at `signature_slot` on this build's chain, when the walk knows `gloas`: the
/// version the build's own `schedule` has for the slot before it.
pub fn version(gloas: Option<Gloas>, signature_slot: u64) -> [u8; 4] {
    let forks = schedule(gloas, &[], signature_slot);
    let epoch = signature_slot.saturating_sub(1) / 32;
    assert!(epoch >= forks.fulu.epoch, "this chain is made after Fulu");
    if epoch >= forks.gloas.epoch {
        forks.gloas.fork_version.0
    } else {
        forks.fulu.fork_version.0
    }
}

/// What an update says and who signs it.
pub struct Make<'a> {
    /// the layout of the attested header and of its state, and the container of the update
    pub era: Era,
    /// the attested header's slot
    pub slot: u64,
    /// the finalized header the attested state names and the update carries; `None` is the zero header with a zero
    /// branch, which a node sends when it does not have the finalized block
    pub finalized: Option<&'a LightClientHeader>,
    /// the next sync committee the attested state names and the update carries; `None` is a zero committee with a zero
    /// branch
    pub next: Option<&'a Committee>,
    pub signers: &'a Committee,
    /// how many of them sign (the first so many)
    pub signed: usize,
    pub signature_slot: u64,
    pub version: [u8; 4],
}

impl Make<'_> {
    /// the attested header, and the branches of the finalized root and of the next committee in its state
    fn attested(&self) -> (LightClientHeader, Vec<B256>, Vec<B256>) {
        let (finalized, next) = (self.era.finalized(), self.era.next());
        let mut chosen = Vec::new();
        if let Some(f) = self.finalized {
            chosen.push((finalized, f.beacon().tree_hash_root()));
        }
        if let Some(n) = self.next {
            chosen.push((next, n.root()));
        }
        let state = Tree::new(chosen);
        let branch = |on: bool, g: u64| if on { state.branch(g) } else { vec![B256::ZERO; depth(g) as usize] };
        (header(self.era, self.slot, state.root()), branch(self.finalized.is_some(), finalized), branch(self.next.is_some(), next))
    }

    fn finalized_header(&self) -> Value {
        self.finalized.map_or_else(|| zero_header(self.era), |f| json!(f))
    }

    pub fn update(&self) -> Update<S> {
        let (attested, finality_branch, next_branch) = self.attested();
        let update: Update<S> = read(
            "an update",
            json!({
                "attested_header": attested,
                "next_sync_committee": self.next.map_or_else(SyncCommittee::<S>::default, |n| n.keys.clone()),
                "next_sync_committee_branch": next_branch,
                "finalized_header": self.finalized_header(),
                "finality_branch": finality_branch,
                "sync_aggregate": self.signers.sign(self.signed, attested.beacon(), self.version),
                "signature_slot": self.signature_slot.to_string(),
            }),
        );
        // read into the container a node's update of this era is read into
        match self.era {
            Era::Earlier => assert!(matches!(update, Update::Electra(_))),
            Era::Gloas => assert!(matches!(update, Update::Gloas(_))),
        }
        update
    }

    pub fn finality(&self) -> FinalityUpdate<S> {
        let (attested, finality_branch, _) = self.attested();
        let update: FinalityUpdate<S> = read(
            "a finality update",
            json!({
                "attested_header": attested,
                "finalized_header": self.finalized_header(),
                "finality_branch": finality_branch,
                "sync_aggregate": self.signers.sign(self.signed, attested.beacon(), self.version),
                "signature_slot": self.signature_slot.to_string(),
            }),
        );
        match self.era {
            Era::Earlier => assert!(matches!(update, FinalityUpdate::Electra(_))),
            Era::Gloas => assert!(matches!(update, FinalityUpdate::Gloas(_))),
        }
        update
    }
}

/// A fork witness (`shared::ForkWitness`): a Gloas header at `slot` whose state holds `fork = { the version before
/// Gloas, gloas.version, gloas.epoch }` where a Gloas state keeps it, signed at `signature_slot` by the first `signed`
/// members of `signers` under `version`. Taken before update `before`.
pub fn witness(before: u32, gloas: Gloas, slot: u64, signers: &Committee, signed: usize, signature_slot: u64, version: [u8; 4]) -> ForkWitness {
    let place = node(FORK_INDEX, FORK_DEPTH as u32);
    let state = Tree::new(vec![(place, B256::from(fork_root(chain::BEFORE_GLOAS, gloas.version, gloas.epoch)))]);
    let attested = header(Era::Gloas, slot, state.root());
    let update: OptimisticUpdate<S> = read(
        "an optimistic update",
        json!({
            "attested_header": attested,
            "sync_aggregate": signers.sign(signed, attested.beacon(), version),
            "signature_slot": signature_slot.to_string(),
        }),
    );
    // (helios reads an optimistic update's header in either of its containers: the header itself says its format)
    assert!(matches!(update.attested_header(), LightClientHeader::Gloas(_)));
    ForkWitness { before, update, epoch: gloas.epoch, version: gloas.version, branch: state.branch(place) }
}

/// A bootstrap at `slot` whose state names `committee` as its current sync committee, and the header's root: what a
/// build would pin as its anchor.
pub fn bootstrap(era: Era, slot: u64, committee: &Committee) -> (Bootstrap<S>, B256) {
    let state = Tree::new(vec![(era.current(), committee.root())]);
    let attested = header(era, slot, state.root());
    let root = attested.beacon().tree_hash_root();
    let bootstrap = read(
        "a bootstrap",
        json!({ "header": attested, "current_sync_committee": committee.keys, "current_sync_committee_branch": state.branch(era.current()) }),
    );
    (bootstrap, root)
}
