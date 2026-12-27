//! The gate program's input as a file a redeemer keeps (`taxis/DESIGN-gate.md` §5).
//!
//! The host builds the program's input from a consensus node and an execution node. After a fork whose formats the
//! program cannot read, those nodes no longer give it an input it accepts. A redeemer who saved the input while the burn
//! was freshly finalized proves from the file, with no node, at any later time.
//!
//! What is saved is the program's own input, the CBOR of its `GateInputs`, with one field blank: the burn's secret (kind
//! 1's signature, kind 2's `r`). The file therefore opens nothing by itself. `load` puts the secret back from the
//! redeemer's key, and the result is the input the program reads, byte for byte (`save` checks that before it writes).
//!
//! ```text
//! file = "tacit-taxis/gate-inputs/v1\n" ‖ u64le chain id ‖ u64le length of body ‖ body ‖ sha256(all before)
//! body = CBOR of the program's `GateInputs`, the burn's `signature` empty (kind 1) or `preimage` zero (kind 2)
//! ```
//!
//! The sum at the end tells a cut or damaged file apart from a whole one. It is no protection: whoever edits a file can
//! make the sum again. What refuses a wrong file is the replay, the same checks the program runs: the light client in the
//! host (this crate has none), and `replay` here for what the program does after it.
//!
//! This module is behind the `saved` feature. The guest does not turn it on, so none of it is in the program.
use crate::{
    execution_state_root, header_format_fits, open_message, redeem_key_v2, statement, statement_v2, Burn, BurnInput,
    BurnInputV2, Refused,
};
use alloy_primitives::{hex, B256};
use k256::schnorr::SigningKey;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

/// the first bytes of every saved file
pub const FILE_TAG: &[u8] = b"tacit-taxis/gate-inputs/v1\n";

/// The program's input (`GateInputs` in `taxis/gate/program/src/shared.rs`), as far as this crate reads it. The host
/// implements this for that type, so what is saved and loaded is the type the guest reads, not a copy of its layout.
pub trait Inputs: Serialize + DeserializeOwned {
    /// `GateInputs.execution_header`
    fn execution_header(&self) -> Option<&[u8]>;
    /// `GateInputs.burn`
    fn burn(&self) -> &Burn;
    fn burn_mut(&mut self) -> &mut Burn;
}

/// The finalized header the light client reached, as far as the program reads it afterwards: its slot and, by its
/// format, the state root it carries or the execution block it commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finalized {
    /// before Gloas: the header carries the execution payload, and with it the state root
    Payload { slot: u64, state_root: B256 },
    /// Gloas and after: the header commits to an execution block's hash
    Gloas { slot: u64, execution_block_hash: B256 },
}

/// why a file is not written, not read, or its inputs not accepted
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// not a saved file: its first bytes are not `FILE_TAG`
    Tag,
    /// the file is cut short, or longer than it says
    Length,
    /// the file's bytes do not hash to its last 32: it changed after it was written
    Sum,
    /// the file was saved for the chain named here, not for this build's
    Chain(u64),
    /// the body does not read as the program's input
    Encoding(String),
    /// the finalized header's format does not fit its slot in the pinned fork schedule
    Format,
    /// a Gloas header with no execution header, or with one that does not hash to the block it commits to
    ExecutionHeader,
    /// the burn does not open under the finalized state root, or the secret given is not this burn's
    Burn(Refused),
    /// (`save`) the file would not give back the program's input byte for byte
    NotTheSameInput,
}

impl core::fmt::Display for Stop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Stop::Tag => write!(f, "not a saved gate input (it does not start with the file tag)"),
            Stop::Length => write!(f, "the file is cut short, or longer than it says"),
            Stop::Sum => write!(f, "the file changed after it was written (its bytes do not hash to its last 32)"),
            Stop::Chain(c) => write!(f, "the file was saved for chain {c}, not for this build's chain"),
            Stop::Encoding(e) => write!(f, "the file's body does not read as the program's input: {e}"),
            Stop::Format => write!(f, "the finalized header's format does not fit its slot in the pinned fork schedule"),
            Stop::ExecutionHeader => write!(f, "the execution header is missing, or is not the finalized block's"),
            Stop::Burn(r) => write!(f, "the burn does not open: {r:?}"),
            Stop::NotTheSameInput => write!(f, "the file would not give back the program's input byte for byte"),
        }
    }
}

impl Finalized {
    /// The execution state root the program reads from this header, as the guest's `state_root` does: the header's format
    /// must be the one the pinned schedule has for its slot; a Gloas header gives the root through `execution`, the
    /// header of the block it commits to; an earlier one carries the root.
    pub fn state_root(&self, gloas_epoch: u64, execution: Option<&[u8]>) -> Result<B256, Stop> {
        let (slot, is_gloas) = match self {
            Finalized::Payload { slot, .. } => (*slot, false),
            Finalized::Gloas { slot, .. } => (*slot, true),
        };
        if !header_format_fits(slot, gloas_epoch, is_gloas) {
            return Err(Stop::Format);
        }
        match self {
            Finalized::Payload { state_root, .. } => Ok(*state_root),
            Finalized::Gloas { execution_block_hash, .. } => {
                execution.and_then(|e| execution_state_root(e, *execution_block_hash)).ok_or(Stop::ExecutionHeader)
            }
        }
    }
}

impl Burn {
    /// This burn without its secret: kind 1's signature empty, kind 2's `r` zero. Everything left is public: the pool,
    /// the seed, the account and storage proofs, and the key the slot holds.
    pub fn sealed(&self) -> Burn {
        match self {
            Burn::V1(b) => Burn::V1(BurnInput { signature: Vec::new(), ..b.clone() }),
            Burn::V2(b) => Burn::V2(BurnInputV2 { preimage: B256::ZERO, ..b.clone() }),
        }
    }

    /// This burn with its secret put in from the redeemer's 32 bytes, as the host's `read_burn` makes it from a node's
    /// answer: for kind 1 the BIP-340 signature of the opening message by that key, with the same auxiliary bytes, so the
    /// signature is the same one; for kind 2 the bytes themselves, `r`. Refused when the slot's key is not this secret's.
    pub fn opened(&self, chain_id: u64, secret: &[u8; 32]) -> Result<Burn, Refused> {
        match self {
            Burn::V1(b) => {
                let key = SigningKey::from_bytes(secret).map_err(|_| Refused::Signature)?;
                if key.verifying_key().to_bytes()[..] != b.redeem_key[..] {
                    return Err(Refused::Signature);
                }
                let aux: [u8; 32] = Sha256::digest(hex::encode(secret).as_bytes()).into();
                let sig = key
                    .sign_prehash_with_aux_rand(&open_message(&statement(chain_id, b.pool, b.seed)), &aux)
                    .map_err(|_| Refused::Signature)?;
                Ok(Burn::V1(BurnInput { signature: sig.to_bytes().to_vec(), ..b.clone() }))
            }
            Burn::V2(b) => {
                let s = statement_v2(chain_id, b.pool, b.seed, b.lock_version, b.horizon);
                if redeem_key_v2(&s, secret) != b.redeem_key {
                    return Err(Refused::Preimage);
                }
                Ok(Burn::V2(BurnInputV2 { preimage: B256::from(*secret), ..b.clone() }))
            }
        }
    }
}

fn encode<T: Serialize>(inputs: &T) -> Result<Vec<u8>, Stop> {
    serde_cbor::to_vec(inputs).map_err(|e| Stop::Encoding(e.to_string()))
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, Stop> {
    serde_cbor::from_slice(body).map_err(|e| Stop::Encoding(e.to_string()))
}

/// `body` as a file: the tag, the chain, the body's length, the body, and the sha256 of all of that
fn wrap(chain_id: u64, body: &[u8]) -> Vec<u8> {
    let mut file = FILE_TAG.to_vec();
    file.extend_from_slice(&chain_id.to_le_bytes());
    file.extend_from_slice(&(body.len() as u64).to_le_bytes());
    file.extend_from_slice(body);
    let sum = Sha256::digest(&file);
    file.extend_from_slice(&sum);
    file
}

/// the body of a whole file saved for `chain_id`
fn unwrap(chain_id: u64, file: &[u8]) -> Result<&[u8], Stop> {
    let tag = FILE_TAG.len();
    if file.len() < tag || &file[..tag] != FILE_TAG {
        return Err(Stop::Tag);
    }
    let word = |at: usize| file.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().expect("eight bytes")));
    let (chain, length) = match (word(tag), word(tag + 8)) {
        (Some(chain), Some(length)) => (chain, length),
        _ => return Err(Stop::Length),
    };
    let body = tag + 16;
    let end = usize::try_from(length).ok().and_then(|n| body.checked_add(n)).ok_or(Stop::Length)?;
    if end.checked_add(32) != Some(file.len()) {
        return Err(Stop::Length);
    }
    if Sha256::digest(&file[..end])[..] != file[end..] {
        return Err(Stop::Sum);
    }
    if chain != chain_id {
        return Err(Stop::Chain(chain));
    }
    Ok(&file[body..end])
}

/// What the program does once its light client has reached `head`, replayed natively on its input: the state root of
/// that header (`Finalized::state_root`), then the burn under it (`Burn::check`). Returns `S`, the value the program
/// would commit. The host runs the light client first, with the code the program runs, and gives what it reached.
pub fn replay<T: Inputs>(chain_id: u64, gloas_epoch: u64, head: &Finalized, inputs: &T) -> Result<Vec<u8>, Stop> {
    let root = head.state_root(gloas_epoch, inputs.execution_header())?;
    inputs.burn().check(root, chain_id).map_err(Stop::Burn)
}

/// The file for `inputs`, the program's input with the burn and its secret in, as the host is about to prove it.
///
/// Nothing is written unless the program would accept it now: `replay` must give `S` under `head`, the finalized header
/// the light client reached from these inputs. So the proofs in the file show the slot as the burn left it, in a
/// finalized state. A head from before the burn, where the slot is still empty, is refused.
///
/// The file holds no secret (`Burn::sealed`), and it is checked to give the program's input back byte for byte once the
/// secret is in again.
pub fn save<T: Inputs>(chain_id: u64, gloas_epoch: u64, head: &Finalized, inputs: &T) -> Result<Vec<u8>, Stop> {
    replay(chain_id, gloas_epoch, head, inputs)?;
    // what the program would read now
    let direct = encode(inputs)?;
    let mut sealed: T = decode(&direct)?;
    *sealed.burn_mut() = inputs.burn().sealed();
    let body = encode(&sealed)?;
    // what it will read from the file: the same bytes, or nothing is written
    let mut back: T = decode(&body)?;
    *back.burn_mut() = inputs.burn().clone();
    if encode(&back)? != direct {
        return Err(Stop::NotTheSameInput);
    }
    Ok(wrap(chain_id, &body))
}

/// The program's input from a file `save` wrote, with the burn's secret put back from the redeemer's 32 bytes
/// (`Burn::opened`). No node is asked anything. This only reads: the caller replays the result (the light client, then
/// `replay`) before it proves, as it does for inputs it fetched.
pub fn load<T: Inputs>(chain_id: u64, file: &[u8], secret: &[u8; 32]) -> Result<T, Stop> {
    let mut inputs: T = decode(unwrap(chain_id, file)?)?;
    let opened = inputs.burn().opened(chain_id, secret).map_err(Stop::Burn)?;
    *inputs.burn_mut() = opened;
    Ok(inputs)
}
