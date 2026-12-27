//! The Bitcoin side of a deposit into `TaxisPool` (or a `TaxisWeGate`): the outputs of the payment transaction. A payment
//! pays the lock (`OP_1 PUSH32 <output key>`, exactly `size` satoshis) and carries, in the same transaction, one
//! OP_RETURN that names who the pool mints to. `TaxisLocks._memo` reads the same bytes: `sol/test/MintDomain.t.sol` and
//! `tests/pay.rs` pin the same known answer, and `sol/test/TaxisPool.t.sol` (`test_the_mint_script_bytes`) the layout.
//!
//! The OP_RETURN script is `6a`, one direct push of 42 bytes (74 with a reference), then in the push `TXMINT`, the 16
//! bytes of the mint domain, the 20 bytes of the Ethereum account and, with 74, a further 32 bytes the pool stores as
//! the payment's reference. The domain is what makes a payment one pool's on one chain: `TaxisLocks.mintDomain()`,
//! `sha256("tacit-taxis/mint" ‖ chain id as 8 bytes, big-endian ‖ the reserver as 20 bytes)[..16]`, where the reserver
//! is the pool (or the gate) that the locks contract reserves for. A payment without the exact domain of the pool it is
//! for mints nothing, and its coin goes to whoever redeems the lock: derive the domain with `mint_domain` and compare it
//! with what `mintDomain()` returns on the chain before paying.
use sha2::{Digest, Sha256};

/// the first six bytes of the OP_RETURN's data
pub const MINT_TAG: &[u8; 6] = b"TXMINT";

/// the bytes before the chain id in the domain's preimage
pub const DOMAIN_PREFIX: &[u8] = b"tacit-taxis/mint";

/// the domain: 16 bytes after the tag
pub type MintDomain = [u8; 16];

/// the length of the data the OP_RETURN pushes: the tag, the domain, the account (and the reference)
const PUSH: usize = 6 + 16 + 20;
const PUSH_REF: usize = PUSH + 32;

/// `TaxisLocks.mintDomain()` of a locks contract on chain `chain_id` whose reserver is `reserver`
pub fn mint_domain(chain_id: u64, reserver: &[u8; 20]) -> MintDomain {
    let mut h = Sha256::new();
    h.update(DOMAIN_PREFIX);
    h.update(chain_id.to_be_bytes());
    h.update(reserver);
    let digest = h.finalize();
    digest[..16].try_into().expect("sha256 is 32 bytes")
}

/// a payment's output to a lock: `OP_1 PUSH32 <output key>`, a taproot output
pub fn lock_script(output_key: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(output_key);
    s
}

/// the OP_RETURN script naming who the payment mints to, with an optional 32-byte reference: 44 bytes, 76 with one
pub fn mint_script(domain: &MintDomain, to: &[u8; 20], reference: Option<&[u8; 32]>) -> Vec<u8> {
    let len = if reference.is_some() { PUSH_REF } else { PUSH };
    let mut s = vec![0x6a, len as u8];
    s.extend_from_slice(MINT_TAG);
    s.extend_from_slice(domain);
    s.extend_from_slice(to);
    if let Some(r) = reference {
        s.extend_from_slice(r);
    }
    s
}

/// the account and reference in a mint script of this `domain`, or `None` if it is not one (the pool refuses a zero
/// account as well). A script that carries another domain is not this pool's, whatever else it is.
pub fn parse_mint_script(domain: &MintDomain, script: &[u8]) -> Option<([u8; 20], Option<[u8; 32]>)> {
    if (script.len() != 2 + PUSH && script.len() != 2 + PUSH_REF) || script[0] != 0x6a || script[1] as usize != script.len() - 2 || &script[2..8] != MINT_TAG {
        return None;
    }
    if &script[8..24] != domain {
        return None;
    }
    let to: [u8; 20] = script[24..44].try_into().ok()?;
    if to == [0u8; 20] {
        return None;
    }
    let reference = if script.len() == 2 + PUSH_REF { Some(script[44..76].try_into().ok()?) } else { None };
    Some((to, reference))
}

/// the two outputs of a payment, `(satoshis, script)`: the lock, then the OP_RETURN (worth nothing). Anything else in
/// the transaction (inputs, change) is the wallet's; there must be no second mint script.
pub fn payment_outputs(domain: &MintDomain, output_key: &[u8; 32], sats: u64, to: &[u8; 20], reference: Option<&[u8; 32]>) -> Vec<(u64, Vec<u8>)> {
    vec![(sats, lock_script(output_key)), (0, mint_script(domain, to, reference))]
}
