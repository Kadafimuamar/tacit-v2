//! The Taxis gate program, kinds 1 and 2: "a burn in an Ethereum pool" (`taxis/DESIGN-gate.md`).
//!
//! Commits exactly the statement bytes `S` of `taxis/STATEMENT-v2.md`, and only when, from private inputs:
//!
//! 1. a light-client bootstrap is the checkpoint pinned below (`verify_bootstrap`), so its sync committee is the
//!    pinned anchor's; sync-committee updates walk from it, and a finality update signed by the committee they reach
//!    gives a finalized beacon header strictly after the anchor;
//! 2. that header's execution state root (in Gloas through an execution header that hashes to the header's
//!    `execution_block_hash`) holds the pool's `redeemKeyOf[seed] = K`;
//! 3. the burn opens the lock (`taxis_gate_core::Burn::check`, by the kind the input names): kind 1, `K` signed
//!    `sha256("tacit-taxis/open/v1" ‖ S)`; kind 2, `K = sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` for an `r` the redeemer
//!    holds, where `S` carries the lock's version and horizon. A burn of one kind opens no lock of the other.
//!
//! Everything the prover supplies is checked against the anchor: the chain's genesis root and its fork schedule up to
//! Fulu are constants here, not inputs. Gloas changes the formats the light client reads, so the walk must know its
//! epoch. A build for a chain where Gloas is history pins it. A build for a chain where it has only a planned date
//! (mainnet) pins no date: until Gloas it takes only signatures under Fulu's version, and from Gloas on it reads the
//! epoch and the version from the chain's own state, shown once by a fork witness (`shared.rs`, top). A fork after
//! Gloas is not known to any build, so the redeemer names it (its epoch and version, `GateInputs::later_forks`) and
//! the committee's signature settles whether it is real: the version is inside what the committee signs. From Gloas on
//! every header is read in the Gloas format, so the program follows a later fork that keeps the light client's header
//! and proof positions and opens nothing after one that changes them (`DESIGN-gate.md` §5). This first build walks
//! every handoff from the anchor inline (`DESIGN-gate.md` §4: the recursive `eth-chain` replaces that walk).
#![no_main]
sp1_zkvm::entrypoint!(main);

use alloy_primitives::B256;
use helios_consensus_core::types::LightClientHeader;
use taxis_gate_core::{execution_state_root, header_format_fits};

mod shared;
use shared::{chain, walk, GateInputs, Reached};

/// the finalized execution state root; in Gloas the header's witness must hash to the committed block hash
fn state_root(reached: &Reached, execution: Option<&[u8]>) -> B256 {
    // the header's format must be the one its slot has: Gloas from the epoch the walk holds, and never without one
    let header = &reached.head;
    let slot = header.beacon().slot;
    let is_gloas = matches!(header, LightClientHeader::Gloas(_));
    assert!(
        header_format_fits(slot, reached.gloas_epoch(), is_gloas),
        "the finalized header's format does not fit its slot"
    );
    if let LightClientHeader::Gloas(h) = header {
        let e = execution.expect("a Gloas header needs its execution header");
        return execution_state_root(e, h.execution_block_hash).expect("the execution header is not the finalized block's");
    }
    *header.execution().expect("no execution payload in the finalized header").state_root()
}

pub fn main() {
    let input: GateInputs = serde_cbor::from_slice(&sp1_zkvm::io::read_vec()).expect("inputs");

    // 1. the light client (`shared::walk`): the bootstrap is the pinned checkpoint and its committee is proven in that
    // header's state; every update in order, the fork witness where it says; the finality update's finalized header,
    // strictly after the anchor.
    let reached = walk(&input).expect("the light client");
    // The head need not sit on an epoch boundary: the finalized checkpoint names the latest block at or before the
    // boundary slot, so when that slot was missed the finalized header is at a lower slot and is as final. What
    // authenticates it is the committee's signature and the finality branch the light client verified, not its slot's
    // alignment, and `header_format_fits` reads the header's own slot.

    // 2–3. the burn in that state and the redeemer's signature
    let root = state_root(&reached, input.execution_header.as_ref().map(|h| &h[..]));
    // a test build that stops here and shows what the light client reached; its vkey opens nothing
    #[cfg(feature = "lc-check")]
    {
        let mut out = reached.head.beacon().slot.to_be_bytes().to_vec();
        out.extend_from_slice(root.as_slice());
        sp1_zkvm::io::commit_slice(&out);
        return;
    }
    let s = input.burn.check(root, chain::CHAIN_ID).expect("no burn opens");
    sp1_zkvm::io::commit_slice(&s);
}
