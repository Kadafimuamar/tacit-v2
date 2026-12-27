//! Pool S batch guest (Ziren): one proof for a set of Ziren proofs.
//!
//! The bridge's hash leg used to publish one Ziren proof for every relay or mint statement, and a publication costs about
//! 65 million gas. A hostile Bitcoin block can force hundreds of relay steps, so the hash leg now publishes this program
//! instead: it checks every proof of a set and commits one id, and `BridgeDualVerifier` takes a statement when a Merkle
//! branch shows it is in a published set.
//!
//! WITNESS (the host writes exactly this):
//!   u32 n                      1 to 256, else abort
//!   n x: [u32; 8] key          the program key the proof is under (`vk.hash_u32()`, eight field elements)
//!        [u8; 32] values       SHA-256 of the values that proof committed
//!   and the n compressed proofs themselves, as the runtime's deferred proofs, in the same order.
//!
//! WHAT IT PROVES: for every i, a valid Ziren proof exists of the program with key_i that committed values hashing to
//! values_i (`verify_zkm_proof`: the recursion layer verifies each proof, and the outer proof is complete only when
//! every one named here was verified). It does not look at which programs they are: the leaf carries the key, and the
//! verifier on Ethereum takes only leaves under the keys it holds for the relay and mint guests.
//!
//! WHAT IT COMMITS: 32 bytes, `id = keccak256(0x02 || uint256(n) || root)`, where
//!   leaf_i = keccak256(0x00 || key_i as eight big-endian u32 || values_i)
//!   node   = keccak256(0x01 || left || right), an odd last node paired with itself
//! which is `BridgeDualVerifier.batchId` and its branch check, byte for byte. The three prefixes keep a leaf, a node and
//! an id apart (all three hash 65 bytes).
#![no_main]
zkm_zkvm::entrypoint!(main);

use tiny_keccak::{Hasher, Keccak};
use zkm_zkvm::io;
use zkm_zkvm::lib::verify::verify_zkm_proof;

/// The most statements one batch holds (`BridgeDualVerifier` refuses a branch that claims more).
const MAX_STATEMENTS: usize = 256;

fn keccak(tag: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(&[tag]);
    h.update(a);
    h.update(b);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

pub fn main() {
    let n = io::read::<u32>() as usize;
    assert!(n >= 1 && n <= MAX_STATEMENTS, "a batch holds 1 to 256 statements");
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(n);
    for _ in 0..n {
        let key = io::read::<[u32; 8]>();
        let values = io::read::<[u8; 32]>();
        verify_zkm_proof(&key, &values);
        let mut key_bytes = [0u8; 32];
        for (i, word) in key.iter().enumerate() {
            key_bytes[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        level.push(keccak(0x00, &key_bytes, &values));
    }
    let mut width = n;
    while width > 1 {
        let mut i = 0;
        while i < width {
            let right = if i + 1 < width { level[i + 1] } else { level[i] };
            level[i / 2] = keccak(0x01, &level[i], &right);
            i += 2;
        }
        width = (width + 1) / 2;
    }
    let mut count = [0u8; 32];
    count[28..].copy_from_slice(&(n as u32).to_be_bytes());
    io::commit_slice(&keccak(0x02, &count, &level[0]));
}
