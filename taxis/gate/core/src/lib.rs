//! The checks of the Taxis gate program for kind 1, "an Ethereum pool's burn" (`taxis/DESIGN-gate.md` §1), once the
//! light client has given a finalized execution state root:
//!
//! 1. the pool's account is in that state (account proof);
//! 2. its storage slot `redeemKeyOf[seed]` holds a nonzero key `K` (storage proof);
//! 3. `K` signed `sha256("tacit-taxis/open/v1" ‖ S)` (BIP-340).
//!
//! Kind 2 (`check_burn_v2`) is the versioned form: its statement also names the lock's version and horizon, and its
//! check 3 is a hash, not a signature: the slot holds `K = sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` and the redeemer
//! shows `r`. Checks 1 and 2 are the same.
//!
//! On success the program commits exactly the statement bytes `S` of `taxis/STATEMENT-v2.md`, and nothing else.
//! Everything here also runs natively, so the checks are tested against real proofs from a node.
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_trie::{proof::verify_proof, Nibbles, TrieAccount};
use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// the tag of every v2 statement (`taxis/STATEMENT-v2.md`: the BLS12-381 key; v1 was the BN254 ceremony's)
pub const STATEMENT_TAG: &[u8] = b"tacit-taxis-statement-v2";
/// the kind of a plain burn in an Ethereum pool: it is in every lock's statement, so it cannot change once a lock is made
pub const KIND_BURN_PLAIN: u32 = 1;
/// the storage position of `TaxisPool.redeemKeyOf` (pinned by the pool's `test_the_gate_slot`)
pub const REDEEM_KEY_SLOT: u64 = 7;
/// the domain of the redeemer's signature
pub const OPEN_TAG: &[u8] = b"tacit-taxis/open/v1";
/// the kind of a versioned burn: the lock's version and horizon are in the statement, and the slot holds a hash key. Like
/// kind 1 it is in every lock's statement, so it cannot change once a lock is made
pub const KIND_BURN_VERSIONED: u32 = 2;
/// the length of kind 2's parameters: chain id 8, pool 20, seed 32, lock version 2, horizon 8
pub const PARAMS_V2: u32 = 70;
/// the domain of kind 2's hash redeem key
pub const REDEEM_TAG_V2: &[u8] = b"tacit-taxis/redeem/v2";

/// `S = tag ‖ u32le kind ‖ u32le len ‖ u64le chainid ‖ pool ‖ seed`, as `TaxisPool.gateValues(seed)` builds it
pub fn statement(chain_id: u64, pool: Address, seed: B256) -> Vec<u8> {
    let mut s = STATEMENT_TAG.to_vec();
    s.extend_from_slice(&KIND_BURN_PLAIN.to_le_bytes());
    s.extend_from_slice(&60u32.to_le_bytes());
    s.extend_from_slice(&chain_id.to_le_bytes());
    s.extend_from_slice(pool.as_slice());
    s.extend_from_slice(seed.as_slice());
    s
}

/// what the redeemer signs: binds the opening to this statement, so a signature for one lock opens no other
pub fn open_message(statement: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(OPEN_TAG).chain_update(statement).finalize().into()
}

/// Kind 2: `S = tag ‖ u32le 2 ‖ u32le 70 ‖ u64le chainid ‖ pool ‖ seed ‖ u16le lockVersion ‖ u64le horizon`.
/// `horizon` is unix seconds (UTC) from which the lock is at risk; the gate does not enforce it (a late redeemer must
/// still be able to open), it only puts it in the statement so the lock describes itself.
pub fn statement_v2(chain_id: u64, pool: Address, seed: B256, lock_version: u16, horizon: u64) -> Vec<u8> {
    let mut s = STATEMENT_TAG.to_vec();
    s.extend_from_slice(&KIND_BURN_VERSIONED.to_le_bytes());
    s.extend_from_slice(&PARAMS_V2.to_le_bytes());
    s.extend_from_slice(&chain_id.to_le_bytes());
    s.extend_from_slice(pool.as_slice());
    s.extend_from_slice(seed.as_slice());
    s.extend_from_slice(&lock_version.to_le_bytes());
    s.extend_from_slice(&horizon.to_le_bytes());
    s
}

/// what the burn of a kind 2 lock stores: `sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` for the redeemer's private `r`.
/// `S` is inside the hash, so a key made for one lock is no key for another, and `r` can be derived from the wallet's
/// seed for each lock without ever being published before the gate opens.
pub fn redeem_key_v2(statement: &[u8], r: &[u8; 32]) -> B256 {
    B256::from(<[u8; 32]>::from(Sha256::new().chain_update(REDEEM_TAG_V2).chain_update(statement).chain_update(r).finalize()))
}

/// the storage key of `redeemKeyOf[seed]`: `keccak256(seed ‖ uint256(7))`
pub fn redeem_key_slot(seed: B256) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(seed.as_slice());
    b[32..].copy_from_slice(&U256::from(REDEEM_KEY_SLOT).to_be_bytes::<32>());
    keccak256(b)
}

/// the encoder of the lists `execution_state_root` reads
pub use alloy_rlp;

/// The state root of the execution block whose hash is `block_hash`, from the header's bytes as the chain hashes them.
/// Only what every header has had is read: the bytes hash to `block_hash`, they are one RLP list, and its fourth item is
/// the 32-byte state root. Fields a later fork appends are hashed with the rest and never read, so they stop nothing.
/// `None` for anything else.
pub fn execution_state_root(raw: &[u8], block_hash: B256) -> Option<B256> {
    if keccak256(raw) != block_hash {
        return None;
    }
    let mut rest = raw;
    let list = alloy_rlp::Header::decode(&mut rest).ok()?;
    if !list.list || list.payload_length != rest.len() {
        return None;
    }
    // parentHash, ommersHash, beneficiary
    for _ in 0..3 {
        let item = alloy_rlp::Header::decode(&mut rest).ok()?;
        rest = rest.get(item.payload_length..)?;
    }
    let root = alloy_rlp::Header::decode(&mut rest).ok()?;
    if root.list || root.payload_length != 32 {
        return None;
    }
    rest.get(..32).map(B256::from_slice)
}

/// Beacon slots in an epoch.
pub const SLOTS_PER_EPOCH: u64 = 32;

/// Whether a finalized header of `slot` may be read in the format it came in: a Gloas header (its execution payload
/// reached through a block hash) only from `gloas_epoch` on, and the earlier format (the payload in the header) only
/// before it. The light client takes a header's format from the header itself, so the program asserts that the format
/// and the Gloas epoch it holds agree, and a header cannot be read in the wrong one. `gloas_epoch` is the epoch the
/// build pins or the walk learned (`Gloas`); a walk that knows no Gloas passes `u64::MAX`, and no Gloas header fits.
pub fn header_format_fits(slot: u64, gloas_epoch: u64, is_gloas: bool) -> bool {
    (slot / SLOTS_PER_EPOCH >= gloas_epoch) == is_gloas
}

/// Gloas as a walk of the light client knows it: the epoch it began at and the version its signatures carry. A build
/// for a chain where Gloas is history pins both. A build for a chain where Gloas has only a planned date pins neither:
/// the date can move, and a build that carried it would stop opening locks if it did. Such a build reads Gloas from
/// the chain's own state, once (`fork_in_gloas_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gloas {
    pub epoch: u64,
    pub version: [u8; 4],
}

/// Where `fork` sits in a Gloas `BeaconState`: node 10 of depth 5 (generalized index 42).
///
/// From Gloas on the state is hashed as a progressive container: its fields in groups of 1, 4, 16, 64, each group a
/// left child and the groups after it the right child, the whole left of the active-fields mix-in. `fork` is field 3,
/// the third of the group of four: root, left (the fields), right (past the first group), left (the group of four),
/// then leaf 2 of 4. The same reading gives the three positions the light client itself uses in a Gloas state
/// (helios 0.12.1: finalized root 223 of depth 9, current and next sync committee 897 and 898 of depth 11), and the
/// tests hold it to a `fork` proof from a real Gloas state.
///
/// A state from before Gloas cannot pass for one here. There the state is a plain container of 38 fields (64 leaves),
/// and node 42 of depth 5 is the parent of fields 20 and 21, `finalized_checkpoint` and `inactivity_scores`. For it to
/// equal a `fork_root` the checkpoint's own root, `sha256(epoch ‖ block root)`, would have to be `sha256(previous
/// version ‖ current version)`: its epoch the four version bytes read as a number (6 on mainnet).
pub const FORK_INDEX: u64 = 10;
pub const FORK_DEPTH: usize = 5;

fn sha_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(a).chain_update(b).finalize().into()
}

/// `hash_tree_root` of the beacon state's `Fork { previous_version, current_version, epoch }`: three fields, so four
/// leaves with the last one zero. A version is its four bytes then zeros; the epoch is little-endian then zeros.
pub fn fork_root(previous: [u8; 4], current: [u8; 4], epoch: u64) -> [u8; 32] {
    let chunk = |b: &[u8]| {
        let mut c = [0u8; 32];
        c[..b.len()].copy_from_slice(b);
        c
    };
    let versions = sha_pair(&chunk(&previous), &chunk(&current));
    let rest = sha_pair(&chunk(&epoch.to_le_bytes()), &[0u8; 32]);
    sha_pair(&versions, &rest)
}

/// Whether `branch` carries `leaf` up to `root` as node `index` of depth `branch.len()` (an SSZ Merkle branch, bottom
/// up). An `index` that does not fit the depth is refused.
pub fn branch_reaches(leaf: [u8; 32], branch: &[B256], index: u64, root: B256) -> bool {
    let mut node = leaf;
    let mut at = index;
    for sibling in branch {
        node = if at & 1 == 1 { sha_pair(&sibling.0, &node) } else { sha_pair(&node, &sibling.0) };
        at >>= 1;
    }
    at == 0 && node == root.0
}

/// Whether the beacon state of root `state_root` holds `fork = { previous, current, epoch }` where a Gloas state keeps
/// it. When `previous` is the version before Gloas, this is the state's own record of the upgrade: `epoch` is the
/// epoch Gloas began at and `current` its version, until the next fork overwrites the field.
pub fn fork_in_gloas_state(state_root: B256, previous: [u8; 4], current: [u8; 4], epoch: u64, branch: &[B256]) -> bool {
    branch.len() == FORK_DEPTH && branch_reaches(fork_root(previous, current, epoch), branch, FORK_INDEX, state_root)
}

/// Whether `signed` of a committee of `of` members is the two thirds a light client needs before it moves.
pub fn two_thirds(signed: u64, of: u64) -> bool {
    of > 0 && signed.saturating_mul(3) >= of.saturating_mul(2)
}

/// A fork after the last one a build pins: the epoch it starts at and the version signatures carry from then on. The
/// redeemer supplies these, and nothing else vouches for them: a sync committee signs a header under the fork version
/// of its own chain, and that version is inside what it signs, so under any other version the committee's signature
/// does not verify. A list that is wrong opens nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LaterFork {
    pub epoch: u64,
    pub version: [u8; 4],
}

/// Whether `later` is a list a proof may name: the first fork after `last_pinned_epoch` and each after the one before
/// it. There is no limit on how many: a longer list costs only the redeemer's own proof.
pub fn later_forks_fit(last_pinned_epoch: u64, later: &[LaterFork]) -> bool {
    let mut after = last_pinned_epoch;
    later.iter().all(|f| {
        let fits = f.epoch > after;
        after = f.epoch;
        fits
    })
}

/// The version a sync committee signs with at `signature_slot`, from the last pinned fork on: the consensus rule takes
/// the fork of the slot before the signature slot. `pinned` is the last pinned fork's version, in force until the first
/// of `later` starts.
pub fn later_fork_version(pinned: [u8; 4], later: &[LaterFork], signature_slot: u64) -> [u8; 4] {
    let epoch = signature_slot.saturating_sub(1) / SLOTS_PER_EPOCH;
    later.iter().rev().find(|f| epoch >= f.epoch).map_or(pinned, |f| f.version)
}

/// the private inputs after the light client: all of them come from the redeemer
pub struct BurnWitness {
    /// the pool's account as the state holds it
    pub account: TrieAccount,
    /// `eth_getProof`'s `accountProof` for the pool
    pub account_proof: Vec<Bytes>,
    /// `eth_getProof`'s `storageProof[0].proof` for `redeemKeyOf[seed]`
    pub storage_proof: Vec<Bytes>,
    /// the key the burn named: the slot's value, and the signer
    pub redeem_key: B256,
    /// BIP-340 signature by `redeem_key` over `open_message(S)`
    pub signature: [u8; 64],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// the pool's account is not in the state root as given
    Account,
    /// the slot does not hold the key as given (this includes an empty slot: no burn yet)
    Storage,
    /// the slot is empty
    NoBurn,
    /// the key is not a BIP-340 key, or the signature is not by it over this statement
    Signature,
    /// (kind 2) the slot's key is not `sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` for the `r` given
    Preimage,
}

/// checks 1 and 2, the same for every kind: the pool's account is in the state, and its slot `redeemKeyOf[seed]` holds
/// the nonzero key given
fn check_slot(
    state_root: B256,
    pool: Address,
    seed: B256,
    account: &TrieAccount,
    account_proof: &[Bytes],
    storage_proof: &[Bytes],
    redeem_key: B256,
) -> Result<(), Refused> {
    verify_proof(state_root, Nibbles::unpack(keccak256(pool)), Some(alloy_rlp::encode(account)), account_proof)
        .map_err(|_| Refused::Account)?;

    let value = U256::from_be_bytes(redeem_key.0);
    if value.is_zero() {
        return Err(Refused::NoBurn);
    }
    let key = Nibbles::unpack(keccak256(redeem_key_slot(seed)));
    verify_proof(account.storage_root, key, Some(alloy_rlp::encode(value)), storage_proof).map_err(|_| Refused::Storage)
}

/// checks 1–3 against a finalized execution state root; returns `S`, the program's only public value
pub fn check_burn(state_root: B256, chain_id: u64, pool: Address, seed: B256, w: &BurnWitness) -> Result<Vec<u8>, Refused> {
    check_slot(state_root, pool, seed, &w.account, &w.account_proof, &w.storage_proof, w.redeem_key)?;

    let s = statement(chain_id, pool, seed);
    let vk = VerifyingKey::from_bytes(w.redeem_key.as_slice()).map_err(|_| Refused::Signature)?;
    let sig = Signature::try_from(&w.signature[..]).map_err(|_| Refused::Signature)?;
    vk.verify_prehash(&open_message(&s), &sig).map_err(|_| Refused::Signature)?;
    Ok(s)
}

/// the private inputs of a kind 2 burn: the same account and storage proofs, and `r` in place of a signature
pub struct BurnWitnessV2 {
    pub account: TrieAccount,
    pub account_proof: Vec<Bytes>,
    pub storage_proof: Vec<Bytes>,
    /// the key the burn named: the slot's value
    pub redeem_key: B256,
    /// the secret `r` with `redeem_key = redeem_key_v2(S, r)`
    pub preimage: [u8; 32],
}

/// Kind 2, checks 1–3 against a finalized execution state root; returns `S`, the program's only public value. Checks 1
/// and 2 are kind 1's. Check 3 is the hash: the slot's key must be `sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)`, where `S`
/// carries the lock's version and horizon as given here, so a redeemer who names another version or horizon is refused.
pub fn check_burn_v2(
    state_root: B256,
    chain_id: u64,
    pool: Address,
    seed: B256,
    lock_version: u16,
    horizon: u64,
    w: &BurnWitnessV2,
) -> Result<Vec<u8>, Refused> {
    check_slot(state_root, pool, seed, &w.account, &w.account_proof, &w.storage_proof, w.redeem_key)?;

    let s = statement_v2(chain_id, pool, seed, lock_version, horizon);
    if redeem_key_v2(&s, &w.preimage) != w.redeem_key {
        return Err(Refused::Preimage);
    }
    Ok(s)
}

/// `BurnWitness` and what it names, as the redeemer's host writes it for the guest
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BurnInput {
    pub pool: Address,
    pub seed: B256,
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
    pub account_proof: Vec<Bytes>,
    pub storage_proof: Vec<Bytes>,
    pub redeem_key: B256,
    pub signature: Vec<u8>,
}

impl BurnInput {
    /// the witness `check_burn` takes; `None` if the signature is not 64 bytes
    pub fn witness(&self) -> Option<BurnWitness> {
        Some(BurnWitness {
            account: TrieAccount {
                nonce: self.nonce,
                balance: self.balance,
                storage_root: self.storage_root,
                code_hash: self.code_hash,
            },
            account_proof: self.account_proof.clone(),
            storage_proof: self.storage_proof.clone(),
            redeem_key: self.redeem_key,
            signature: self.signature.as_slice().try_into().ok()?,
        })
    }
}

/// `BurnWitnessV2` and what it names (the pool, the seed, and the version and horizon the lock's statement carries)
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BurnInputV2 {
    pub pool: Address,
    pub seed: B256,
    pub lock_version: u16,
    pub horizon: u64,
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
    pub account_proof: Vec<Bytes>,
    pub storage_proof: Vec<Bytes>,
    pub redeem_key: B256,
    pub preimage: B256,
}

impl BurnInputV2 {
    pub fn witness(&self) -> BurnWitnessV2 {
        BurnWitnessV2 {
            account: TrieAccount {
                nonce: self.nonce,
                balance: self.balance,
                storage_root: self.storage_root,
                code_hash: self.code_hash,
            },
            account_proof: self.account_proof.clone(),
            storage_proof: self.storage_proof.clone(),
            redeem_key: self.redeem_key,
            preimage: self.preimage.0,
        }
    }
}

/// The burn a redeemer shows the program, by the pool's kind: kind 1 shows a signature by the key the slot holds, kind 2
/// the secret whose hash the slot holds. One program opens locks of both: it reads which this is from its input.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Burn {
    V1(BurnInput),
    V2(BurnInputV2),
}

impl Burn {
    /// the pool the burn is in
    pub fn pool(&self) -> Address {
        match self {
            Burn::V1(b) => b.pool,
            Burn::V2(b) => b.pool,
        }
    }

    /// the lock's seed
    pub fn seed(&self) -> B256 {
        match self {
            Burn::V1(b) => b.seed,
            Burn::V2(b) => b.seed,
        }
    }

    /// The program's last step, for either kind: checks 1–3 of the kind the burn is of, against a finalized execution
    /// state root; returns `S`, the program's only public value. A burn of one kind never opens a lock of the other: the
    /// slot's value is a BIP-340 key to kind 1 and a hash to kind 2, and neither is the other's.
    pub fn check(&self, state_root: B256, chain_id: u64) -> Result<Vec<u8>, Refused> {
        match self {
            Burn::V1(b) => {
                let w = b.witness().ok_or(Refused::Signature)?;
                check_burn(state_root, chain_id, b.pool, b.seed, &w)
            }
            Burn::V2(b) => check_burn_v2(state_root, chain_id, b.pool, b.seed, b.lock_version, b.horizon, &b.witness()),
        }
    }
}

/// the program's input as a file a redeemer keeps (the host's `--save` and `--load`); the guest does not build it
#[cfg(feature = "saved")]
pub mod saved;
