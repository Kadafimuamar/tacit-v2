//! Byte encoding of a batch, `(BatchContext, spends)`, used by the host to build the guest's stdin and by the guest
//! to parse it (`zkm_zkvm::io::{read_vec, commit_slice}` take/produce plain bytes, not typed values, so *something*
//! has to define this layout -- doing it here means it is covered by this crate's own `cargo test`).
//!
//! Every multi-byte integer is big-endian. Layout:
//! `verifier_addr(20) pool_addr(20) chain_id(8) count(4) spend[count]`, where each `spend` is
//! `pub_words(8 * 32) packet_len(4) packet(packet_len)`: the eight public words, then the garnish v2 packet with its
//! length in bytes in front.
//!
//! `decode_batch` refuses a count of 0 or above 256, a public word at or above the field modulus, input that ends
//! early, and bytes after the last spend. It borrows the packets from the input. Whether a packet is a valid garnish
//! is not decided here: `prove_batch` checks that.

use crate::garnish::is_canonical;
use crate::{BatchContext, Spend};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    NotAField,
    BadCount,
    TrailingBytes,
}

/// Bytes before the first spend: the two addresses, the chain id and the count.
pub const HEADER_BYTES: usize = 20 + 20 + 8 + 4;
/// Bytes of one spend besides its packet: the eight public words and the packet length.
pub const SPEND_OVERHEAD_BYTES: usize = 8 * 32 + 4;

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.b.len() - self.p {
            return Err(DecodeError::Truncated);
        }
        let out = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

/// The length in bytes of `encode_batch`'s output for these spends.
pub fn encoded_len(spends: &[Spend]) -> usize {
    HEADER_BYTES + spends.iter().map(|s| SPEND_OVERHEAD_BYTES + s.packet.len()).sum::<usize>()
}

/// Encodes a batch. Panics if a packet is 2^32 bytes or longer (no valid packet is over 123,964 bytes).
pub fn encode_batch(ctx: &BatchContext, spends: &[Spend]) -> Vec<u8> {
    let mut w = Vec::with_capacity(encoded_len(spends));
    w.extend_from_slice(&ctx.verifier_addr);
    w.extend_from_slice(&ctx.pool_addr);
    w.extend_from_slice(&ctx.chain_id.to_be_bytes());
    w.extend_from_slice(&(spends.len() as u32).to_be_bytes());
    for spend in spends {
        for word in &spend.pub_words {
            w.extend_from_slice(word);
        }
        let len = u32::try_from(spend.packet.len()).expect("packet length fits 32 bits");
        w.extend_from_slice(&len.to_be_bytes());
        w.extend_from_slice(spend.packet);
    }
    w
}

pub fn decode_batch(bytes: &[u8]) -> Result<(BatchContext, Vec<Spend<'_>>), DecodeError> {
    let mut r = Reader::new(bytes);
    let verifier_addr = r.array::<20>()?;
    let pool_addr = r.array::<20>()?;
    let chain_id = r.u64()?;
    let count = r.u32()? as usize;
    if count == 0 || count > 256 {
        return Err(DecodeError::BadCount);
    }
    let mut spends = Vec::with_capacity(count);
    for _ in 0..count {
        let mut pub_words = [[0u8; 32]; 8];
        for word in pub_words.iter_mut() {
            *word = r.array::<32>()?;
            if !is_canonical(word) {
                return Err(DecodeError::NotAField);
            }
        }
        let len = r.u32()? as usize;
        let packet = r.take(len)?;
        spends.push(Spend { pub_words, packet });
    }
    if r.p != bytes.len() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok((BatchContext { chain_id, verifier_addr, pool_addr }, spends))
}
