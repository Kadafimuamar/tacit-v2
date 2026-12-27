//! The garnish v2 verifier (FRI32G23) in Rust: a port of the on-chain program `contracts/poolv2/garnish/garnish.yul`
//! (compiled runtime `smoke/garnish.bin`, pinned in `garnish/pins.json` and in `DualMode.GARNISH_RUNTIME`).
//!
//! `verify` takes what the program takes as calldata, the eight public words followed by the packet, and gives
//! `Ok(())` where the program returns the word 1 and `Err(code)` where it reverts with that reject code. It is meant to
//! accept and refuse exactly the same inputs with the same code; `tests/garnish_differential.rs` replays a corpus
//! recorded from the real runtime on a local chain.
//!
//! The port follows the program statement by statement, so its comments name the Yul function each part mirrors. What
//! the program reads from memory it wrote earlier is a local value here. Points where the program's behaviour is easy to
//! get wrong from a description of FRI, and is kept as it is:
//! - Calldata past its end reads as zero bytes (`calldataload`, `calldatacopy`). A short packet is therefore not refused
//!   for its length up front: the missing words and siblings are zeros and the first check they fail gives the code.
//!   The length is checked last (the sibling cursor must sit exactly at the end, reject 1).
//! - The roots of the three committed trees and of the three FRI layers (words 8 to 10 and 47 to 49) are compared as
//!   whole 32-byte words with a 28-byte digest padded by four zero bytes; they are never checked to be field elements.
//! - A sibling is the 28 bytes at the cursor. One is read before the node cache is consulted and is not consumed
//!   when the cache answers.
//! - An opening that reaches a cached node ends there without comparing with the root.
//! - The public words, the 36 openings and the 33 tail coefficients are checked to be canonical before anything is
//!   hashed; the leaf values of a query are checked when their leaf is opened; the nonce only has to be below 2^64.
//! - Reject codes 3 and 4 (a failed modexp or SHA-256 precompile call) cannot happen here and are never returned.
#![forbid(unsafe_code)]

use crate::Fr;
use ark_ff::{BigInt, BigInteger, Field, MontFp, PrimeField};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

/// Why an input was refused: the reject code the on-chain program reverts with (one 32-byte word holding this number).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reject {
    /// 1: the packet does not end exactly at the last Merkle sibling.
    Length = 1,
    /// 2: inverse of zero (a query point equal to z or to z times the trace generator).
    InverseOfZero = 2,
    /// 3: the modexp precompile failed. Never returned by this port.
    Modexp = 3,
    /// 4: the SHA-256 precompile failed. Never returned by this port.
    Sha256 = 4,
    /// 5: a word that must be a field element is at or above the modulus, or the nonce is at or above 2^64.
    NonCanonical = 5,
    /// 6: z is a point of the trace domain.
    TraceDomain = 6,
    /// 7: the quotient identity does not hold at z.
    Quotient = 7,
    /// 8: a Merkle climb ends at another root.
    MerkleRoot = 8,
    /// 10: the folded value differs from the tail polynomial at the query point.
    Tail = 10,
    /// 11: a recomputed node differs from the cached one.
    CachedNode = 11,
    /// 12: a zero node or sibling in the cached levels.
    ZeroNode = 12,
    /// 13: the state after the nonce does not have 23 leading zero bits.
    Grind = 13,
}

impl Reject {
    /// The number the on-chain program reverts with.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The largest packet the program can accept, in bytes (`garnish/pins.json` `max_packet_bytes`). `verify` does not
/// test it: the sibling cursor cannot end further than this, so a longer packet fails the length rule.
pub const MAX_PACKET_BYTES: usize = 123_964;

/// Root of the fixed table's Merkle tree (`garnish/pins.json` `fixed_root`).
pub(crate) const FIXED_ROOT: [u8; 32] = [
    0x4f, 0x73, 0x3b, 0xf9, 0xf2, 0x3d, 0x71, 0x65, 0x71, 0xf9, 0x39, 0xed, 0x14, 0x34, 0xbd, 0x93, 0x0a, 0xd6, 0x6b, 0x3a, 0x0e,
    0xaf, 0x74, 0x66, 0x51, 0x52, 0x50, 0xcc, 0x00, 0x00, 0x00, 0x00,
];

// The numbers of the rendered program, by the name render.py gives them where it has one.
/// Inverse of 8192, the trace length.
pub(crate) const INV_N: Fr = MontFp!("52429474311457351833148979797674712668032631290505600757439766651757436338177");
/// Primitive root of unity of order 8192: the trace generator.
pub(crate) const W: Fr = MontFp!("32731401973776920074999878620293785439674386180695720638377027142500196583783");
/// Primitive root of unity of order 2^18: the generator of the evaluation domain (shifted by 7).
pub(crate) const ROOT: Fr = MontFp!("20439484849038267462774237595151440867617792718791690563928621375157525968123");
/// Inverse of `ROOT`.
pub(crate) const INVROOT: Fr = MontFp!("8012864205405530136335554100414544723366478244354019730357473889026796229075");
/// Inverse of 7.
pub(crate) const INV7: Fr = MontFp!("14981678621464625851270783002338847382197300714436467949315331057125308909861");
/// One half.
pub(crate) const HALF: Fr = MontFp!("26217937587563095239723870254092982918845276250263818911301829349969290592257");
/// The primitive eighth root of unity w8 = ROOT^(2^15), its square and its fourth power (minus one): the factors
/// `fold` applies for bits 0, 1 and 2 of the queried slot.
pub(crate) const SLOT_1: Fr = MontFp!("23674694431658770659612952115660802947967373701506253797663184111817857449850");
pub(crate) const SLOT_2: Fr = MontFp!("3465144826073652318776269530687742778270252468765361963008");
pub(crate) const SLOT_4: Fr = MontFp!("52435875175126190479447740508185965837690552500527637822603658699938581184512");
/// The inverse of w8, its square and its cube: the factors of the second, third and fourth pair of a fold.
pub(crate) const PAIR_1: Fr = MontFp!("43750592090951839482975286585531043674810095682058858279538876507215901405139");
pub(crate) const PAIR_2: Fr = MontFp!("52435875175126190475982595682112313518914282969839895044333406231173219221505");
pub(crate) const PAIR_3: Fr = MontFp!("28761180743467419819834788392525162889723178799021384024940474588120723734663");
/// The four diagonal constants of the width-4 internal layer of Poseidon2.
pub(crate) const DIAG4: [Fr; 4] = [
    MontFp!("3318655301660913042182619814759206048255383170476851554953749170663204936509"),
    MontFp!("44109141949870474831175246250426841318460684547410744873114578168622501784228"),
    MontFp!("29659240597933972492294679304149537656111319867730125083673280425768884331730"),
    MontFp!("22737209252563391582737936950219322780303060945177735953720593600577551054727"),
];

const ZERO: Fr = Fr::ZERO;
const ONE: Fr = Fr::ONE;
const FOUR: Fr = MontFp!("4");
const SEVEN: Fr = MontFp!("7");

/// Queries, and the words of one query block: 19 fixed, 5 witness, 1 permutation and 6 quotient leaf values, then the
/// leaves of the three FRI layers without the queried slot (7, 7 and 3 values).
const QUERIES: usize = 32;
const BLOCK_WORDS: usize = 48;
/// Calldata word numbers: the three tree roots, the 36 openings, the three FRI roots, the 33 tail coefficients, the
/// nonce, and the first query block. Words 0 to 7 are the public words.
const WORD_ROOTS: usize = 8;
const WORD_OPENINGS: usize = 11;
const OPENINGS: usize = 36;
const WORD_FRI_ROOTS: usize = 47;
const WORD_TAIL: usize = 50;
const TAIL: usize = 33;
const WORD_NONCE: usize = 83;
const WORD_QUERIES: usize = 84;
/// Bytes of one Merkle sibling, and of the public words that precede the packet in the calldata.
const SIBLING: usize = 28;
const PUBLIC_BYTES: usize = 256;
/// The levels below the root that go through the node cache, and the nodes of one cache (keys 2 to 255).
const CACHED_LEVELS: usize = 7;
const CACHE_NODES: usize = 256;

/// Operation counters for cost estimates (cargo feature `count`, off in the guest): one set per thread, bumped by
/// every `verify` on that thread until `take` reads and clears it.
#[cfg(feature = "count")]
pub mod count {
    use std::cell::Cell;

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Counts {
        /// Keccak-256 calls, and the Keccak-f permutations they take (one per 136 bytes started, padding included).
        pub keccak_calls: u64,
        pub keccak_blocks: u64,
        /// SHA-256 calls, and the compressions they take (one per 64 bytes started, padding included).
        pub sha256_calls: u64,
        pub sha256_blocks: u64,
        /// Field multiplications (squarings included), those inside the exponentiations too.
        pub field_muls: u64,
        /// Field inversions.
        pub field_invs: u64,
        /// Exponentiations the program does with the modexp precompile (their multiplications are in `field_muls`).
        pub exponentiations: u64,
        /// 32-byte words turned into field elements (one Montgomery multiplication each, not in `field_muls`) and back.
        pub field_decodes: u64,
        pub field_encodes: u64,
    }

    thread_local! {
        static COUNTS: Cell<Counts> = const { Cell::new(Counts { keccak_calls: 0, keccak_blocks: 0, sha256_calls: 0, sha256_blocks: 0, field_muls: 0, field_invs: 0, exponentiations: 0, field_decodes: 0, field_encodes: 0 }) };
    }

    /// The counts since the last `take` on this thread; clears them.
    pub fn take() -> Counts {
        COUNTS.with(|c| c.replace(Counts::default()))
    }

    pub(super) fn bump(f: impl FnOnce(&mut Counts)) {
        COUNTS.with(|c| {
            let mut v = c.get();
            f(&mut v);
            c.set(v);
        })
    }
}

#[cfg(feature = "count")]
macro_rules! tick {
    ($field:ident, $n:expr) => {
        count::bump(|c| c.$field += $n as u64)
    };
}
#[cfg(not(feature = "count"))]
macro_rules! tick {
    ($field:ident, $n:expr) => {{
        let _ = $n;
    }};
}

// Field arithmetic (Yul: plus, minus, times, power, inv). Additions and subtractions are the field type's own.

fn times(x: Fr, y: Fr) -> Fr {
    tick!(field_muls, 1);
    x * y
}

/// x to the power n by square and multiply, lowest bit first (Yul `power`; also what the program asks of the modexp
/// precompile in `rootPower`).
fn power(mut x: Fr, mut n: usize) -> Fr {
    let mut y = ONE;
    while n != 0 {
        if n & 1 == 1 {
            y = times(x, y);
        }
        x = times(x, x);
        n >>= 1;
    }
    y
}

/// Inverse of a nonzero x; reject 2 for zero.
fn inv(x: Fr) -> Result<Fr, Reject> {
    tick!(field_invs, 1);
    x.inverse().ok_or(Reject::InverseOfZero)
}

/// x to the fifth power, the Poseidon2 S-box.
fn fifth(x: Fr) -> Fr {
    let t = times(x, x);
    times(times(t, t), x)
}

fn squarings(mut x: Fr, n: usize) -> Fr {
    for _ in 0..n {
        x = times(x, x);
    }
    x
}

// Words and field elements.

fn limbs(word: &[u8; 32]) -> BigInt<4> {
    let mut l = [0u64; 4];
    for (i, chunk) in word.chunks_exact(8).enumerate() {
        let mut v = 0u64;
        for b in chunk {
            v = (v << 8) | u64::from(*b);
        }
        l[3 - i] = v;
    }
    BigInt::new(l)
}

/// True when the big-endian word is below the field modulus.
pub fn is_canonical(word: &[u8; 32]) -> bool {
    limbs(word) < Fr::MODULUS
}

/// A word that must be canonical, as a field element; reject 5 otherwise (Yul `field`).
fn element(word: &[u8; 32]) -> Result<Fr, Reject> {
    tick!(field_decodes, 1);
    Fr::from_bigint(limbs(word)).ok_or(Reject::NonCanonical)
}

/// A 256-bit hash reduced modulo the field prime (Yul `mod(s, P)`). 2^256 is below three times the prime, so two
/// subtractions at most.
fn reduce(word: &[u8; 32]) -> Fr {
    tick!(field_decodes, 1);
    let mut x = limbs(word);
    while x >= Fr::MODULUS {
        x.sub_with_borrow(&Fr::MODULUS);
    }
    Fr::from_bigint(x).expect("below the modulus")
}

/// The canonical big-endian word of a field element.
fn word_of(x: Fr) -> [u8; 32] {
    tick!(field_encodes, 1);
    let l = x.into_bigint().0;
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&l[3 - i].to_be_bytes());
    }
    out
}

fn word_of_usize(x: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&(x as u64).to_be_bytes());
    out
}

// Hashes.

/// SHA-256 of the parts in order (Yul `sha` over memory the caller laid out).
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut len = 0usize;
    for p in parts {
        h.update(p);
        len += p.len();
    }
    tick!(sha256_calls, 1);
    tick!(sha256_blocks, (len + 8) / 64 + 1);
    h.finalize().into()
}

/// SHA-256 of the state h, the word x and the tag byte (Yul `digest`): the permutation challenges and the query indices.
fn digest(h: &[u8; 32], x: usize, tag: u8) -> [u8; 32] {
    sha256(&[h, &word_of_usize(x), &[tag]])
}

/// Keccak-256 of the words, truncated to the 28-byte Merkle digest: the low four bytes are zero (Yul `trim(keccak256(..))`).
fn keccak_trimmed(words: &[[u8; 32]]) -> [u8; 32] {
    tick!(keccak_calls, 1);
    tick!(keccak_blocks, words.len() * 32 / 136 + 1);
    let mut k = Keccak::v256();
    for w in words {
        k.update(w);
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    trim(out)
}

fn trim(mut h: [u8; 32]) -> [u8; 32] {
    h[SIBLING..].fill(0);
    h
}

/// The seven Merkle trees, each with its own node cache.
#[derive(Clone, Copy)]
enum Tree {
    Fixed,
    Witness,
    Permutation,
    Quotient,
    Fri0,
    Fri1,
    Fri2,
}

impl Tree {
    /// Levels from a leaf to the root.
    fn depth(self) -> usize {
        match self {
            Tree::Fixed | Tree::Witness | Tree::Permutation | Tree::Quotient => 18,
            Tree::Fri0 => 15,
            Tree::Fri1 => 12,
            Tree::Fri2 => 10,
        }
    }
    fn cache(self) -> usize {
        self as usize * CACHE_NODES
    }
}

/// What `prepareBatch` stores for one query: the index, the point 7 * ROOT^index, and the inverse of
/// (point - z)(point - z * W).
#[derive(Clone, Copy)]
struct Query {
    index: usize,
    point: Fr,
    inverse: Fr,
}

/// The values the queries share.
struct Batch {
    z: Fr,
    /// z times the trace generator.
    zw: Fr,
    /// The 67 powers of the batching challenge (Yul `weights`).
    weights: [Fr; 67],
    /// The weighted openings at z and at z times the generator (memory 0x1900 and 0x1920).
    at_z: Fr,
    at_zw: Fr,
    /// The three fold challenges (memory 0x1400).
    challenges: [Fr; 3],
    tail: [Fr; TAIL],
}

struct Verifier<'a> {
    public: &'a [[u8; 32]; 8],
    packet: &'a [u8],
    /// The sibling cursor, a calldata byte offset (memory 0x1800).
    cursor: usize,
    /// The node caches of the seven trees, 256 nodes each; an all-zero node is an empty entry (memory 0x3000 to 0x10fff).
    cache: Vec<[u8; 32]>,
}

impl Verifier<'_> {
    fn size(&self) -> usize {
        PUBLIC_BYTES + self.packet.len()
    }

    /// The 32 calldata bytes at byte offset `at`, zero past the end (`calldataload`).
    fn load(&self, at: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        if at >= PUBLIC_BYTES {
            let from = at - PUBLIC_BYTES;
            if from < self.packet.len() {
                let n = core::cmp::min(32, self.packet.len() - from);
                out[..n].copy_from_slice(&self.packet[from..from + n]);
            }
        } else {
            for (k, b) in out.iter_mut().enumerate() {
                let p = at + k;
                *b = if p < PUBLIC_BYTES {
                    self.public[p / 32][p % 32]
                } else {
                    self.packet.get(p - PUBLIC_BYTES).copied().unwrap_or(0)
                };
            }
        }
        out
    }

    /// Calldata word i (Yul `cd`).
    fn word(&self, i: usize) -> [u8; 32] {
        if i < 8 {
            self.public[i]
        } else {
            self.load(32 * i)
        }
    }

    /// Transcript step: SHA-256 of the state, the n calldata words from word `first`, and the tag byte (Yul `absorb`).
    fn absorb(&self, state: &[u8; 32], first: usize, n: usize, tag: u8) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(state);
        for i in first..first + n {
            h.update(self.word(i));
        }
        h.update([tag]);
        tick!(sha256_calls, 1);
        tick!(sha256_blocks, (32 * (n + 1) + 1 + 8) / 64 + 1);
        h.finalize().into()
    }

    /// Climbs from the leaf hash `h` at `index` towards `root` with the siblings at the cursor (the part of Yul `open`
    /// after the leaf hash). The levels nearest the leaf take one sibling each. The seven levels below the root go
    /// through the tree's cache: a cached node must equal the recomputed one (reject 11) and ends the climb with no
    /// sibling taken for that level or above; otherwise the node and its sibling are stored (reject 12 if either is
    /// zero). A climb that reaches the top must give `root` (reject 8).
    fn climb(&mut self, tree: Tree, mut h: [u8; 32], index: usize, root: &[u8; 32]) -> Result<(), Reject> {
        let depth = tree.depth();
        let mut key = (1usize << depth) | index;
        let mut path = self.cursor;
        for _ in 0..depth - CACHED_LEVELS {
            let sibling = trim(self.load(path));
            h = parent(key, &h, &sibling);
            key >>= 1;
            path += SIBLING;
        }
        while key > 1 {
            let sibling = trim(self.load(path));
            let at = tree.cache() + key;
            let old = self.cache[at];
            if old != [0u8; 32] {
                if old != h {
                    return Err(Reject::CachedNode);
                }
                self.cursor = path;
                return Ok(());
            }
            if h == [0u8; 32] || sibling == [0u8; 32] {
                return Err(Reject::ZeroNode);
            }
            self.cache[at] = h;
            self.cache[at ^ 1] = sibling;
            h = parent(key, &h, &sibling);
            path += SIBLING;
            key >>= 1;
        }
        self.cursor = path;
        if h != *root {
            return Err(Reject::MerkleRoot);
        }
        Ok(())
    }

    /// Opens the leaf of `out.len()` calldata words at word `pos` of one of the four 2^18-leaf trees (Yul `open` at
    /// depth 18): the words must be canonical (reject 5), then the leaf is climbed to `root`. Gives the values.
    fn open(&mut self, tree: Tree, pos: usize, index: usize, root: &[u8; 32], out: &mut [Fr]) -> Result<(), Reject> {
        let mut words = [[0u8; 32]; 19];
        let n = out.len();
        for k in 0..n {
            words[k] = self.word(pos + k);
            out[k] = element(&words[k])?;
        }
        let h = keccak_trimmed(&words[..n]);
        self.climb(tree, h, index, root)
    }

    /// One FRI fold round (Yul `fold`). The leaf is the `width - 1` calldata words at `pos` (canonical, reject 5) with
    /// the value carried from the previous layer put at the queried slot; it is opened against the round's root and
    /// folded by the round's challenge: three binary folds for a leaf of 8, two for a leaf of 4, each with a factor
    /// one half. `x` is the inverse of the query point at this layer.
    fn fold(&mut self, batch: &Batch, pos: usize, index: usize, x: Fr, round: usize, expected: Fr) -> Result<Fr, Reject> {
        let (width, tree) = match round {
            0 => (8, Tree::Fri0),
            1 => (8, Tree::Fri1),
            _ => (4, Tree::Fri2),
        };
        let depth = tree.depth();
        let leaf = index & ((1 << depth) - 1);
        let mut slot = index >> depth;
        let mut words = [[0u8; 32]; 8];
        let mut v = [ZERO; 8];
        for k in 0..width - 1 {
            let to = if k < slot { k } else { k + 1 };
            words[to] = self.word(pos + k);
            v[to] = element(&words[to])?;
        }
        words[slot] = word_of(expected);
        v[slot] = expected;
        let h = keccak_trimmed(&words[..width]);
        self.climb(tree, h, leaf, &self.word(WORD_FRI_ROOTS + round))?;

        let mut scale = times(batch.challenges[round], x);
        if width == 4 {
            slot <<= 1;
        }
        if slot & 1 != 0 {
            scale = times(scale, SLOT_1);
        }
        if slot & 2 != 0 {
            scale = times(scale, SLOT_2);
        }
        if slot & 4 != 0 {
            scale = times(scale, SLOT_4);
        }
        if width == 8 {
            v[0] = half_fold(v[0], v[4], scale);
            v[1] = half_fold(v[1], v[5], times(scale, PAIR_1));
            v[2] = half_fold(v[2], v[6], times(scale, PAIR_2));
            v[3] = half_fold(v[3], v[7], times(scale, PAIR_3));
            scale = times(scale, scale);
        }
        v[0] = half_fold(v[0], v[2], scale);
        v[1] = half_fold(v[1], v[3], times(scale, PAIR_2));
        scale = times(scale, scale);
        Ok(half_fold(v[0], v[1], scale))
    }

    /// One query (Yul `query`): opens the fixed, witness, permutation and quotient leaves at the query index,
    /// evaluates the combined opening, folds it through the three FRI layers and compares with the tail polynomial
    /// (33 coefficients in x^256) at the query point (reject 10).
    fn query(&mut self, batch: &Batch, pos: usize, q: &Query) -> Result<(), Reject> {
        let mut columns = [ZERO; 31];
        let (fixed, rest) = columns.split_at_mut(19);
        let (witness, rest) = rest.split_at_mut(5);
        let (permutation, quotient) = rest.split_at_mut(1);
        self.open(Tree::Fixed, pos, q.index, &FIXED_ROOT, fixed)?;
        self.open(Tree::Witness, pos + 19, q.index, &self.word(WORD_ROOTS), witness)?;
        self.open(Tree::Permutation, pos + 24, q.index, &self.word(WORD_ROOTS + 1), permutation)?;
        self.open(Tree::Quotient, pos + 25, q.index, &self.word(WORD_ROOTS + 2), quotient)?;

        let mut y = combined(batch, &columns, q);
        let mut index = q.index;
        let mut x = times(INV7, power(INVROOT, index));
        tick!(exponentiations, 1);
        y = self.fold(batch, pos + 31, index, x, 0, y)?;
        x = squarings(x, 3);
        index &= 32767;
        y = self.fold(batch, pos + 38, index, x, 1, y)?;
        x = squarings(x, 3);
        index &= 4095;
        y = self.fold(batch, pos + 45, index, x, 2, y)?;

        let x = squarings(q.point, 8);
        let mut f = ZERO;
        for c in batch.tail.iter().rev() {
            f = times(f, x) + c;
        }
        if f != y {
            return Err(Reject::Tail);
        }
        Ok(())
    }
}

/// The parent of the node `h` with key `key` and its sibling: the node goes right when the key's low bit is set.
fn parent(key: usize, h: &[u8; 32], sibling: &[u8; 32]) -> [u8; 32] {
    if key & 1 == 0 {
        keccak_trimmed(&[*h, *sibling])
    } else {
        keccak_trimmed(&[*sibling, *h])
    }
}

/// One binary fold: half of ((a + b) + (a - b) * scale).
fn half_fold(a: Fr, b: Fr, scale: Fr) -> Fr {
    times(HALF, (a + b) + times(a - b, scale))
}

/// Combined opening at a query point (Yul `batch`): the weighted sum h of the 31 leaf columns, plus weight 31 times
/// (h minus its value at z) over (x - z), plus the five-column sum (wires a, b, c, d and the permutation product:
/// columns 19 to 22 and 24) minus its value at the shifted point over (x - z * W).
fn combined(batch: &Batch, columns: &[Fr; 31], q: &Query) -> Fr {
    let mut h = ZERO;
    for i in 0..31 {
        h += times(columns[i], batch.weights[i]);
    }
    let mut v = ZERO;
    for (k, i) in [19usize, 20, 21, 22, 24].into_iter().enumerate() {
        v += times(columns[i], batch.weights[62 + k]);
    }
    let u = times(batch.weights[31], h - batch.at_z);
    let v = v - batch.at_zw;
    let x = q.point;
    h + times(times(u, x - batch.zw) + times(v, x - batch.z), q.inverse)
}

/// The public-input polynomial at z (public word i times the Lagrange basis of row i over the eight public rows), the
/// Lagrange basis of row zero at z, and z^8192 - 1 (Yul `publicEval`). Reject 6 when z is in the trace domain.
fn public_eval(public: &[Fr; 8], z: Fr) -> Result<(Fr, Fr, Fr), Reject> {
    let v = power(z, 8192) - ONE;
    if v == ZERO {
        return Err(Reject::TraceDomain);
    }
    let c = times(v, INV_N);
    let mut x = ONE;
    let mut pi = ZERO;
    let mut l0 = ZERO;
    for (i, word) in public.iter().enumerate() {
        let l = times(times(c, x), inv(z - x)?);
        if i == 0 {
            l0 = l;
        }
        pi += times(*word, l);
        x = times(x, W);
    }
    Ok((pi, l0, v))
}

/// The openings: `at(i)` is committed column i at z (Yul `ev`), `next(j)` wire j at z times the trace generator, 4
/// being the permutation product (Yul `nxt`).
struct Openings([Fr; OPENINGS]);

impl Openings {
    fn at(&self, i: usize) -> Fr {
        self.0[i]
    }
    fn next(&self, j: usize) -> Fr {
        self.0[31 + j]
    }
}

/// Poseidon2 round relation of one row type (Yul `pose`): k is 0 for the initial linear layer, 1 for a full round and
/// 2 for a partial round; wide is false for the width-3 permutation and true for the width-4 one. Each lane receives
/// the selector times (state after the round minus the next row).
fn pose(e: &Openings, lanes: &mut [Fr; 4], k: usize, wide: bool) {
    let selector = e.at(5 + k + if wide { 3 } else { 0 });
    let mut lane = |j: usize, value: Fr| lanes[j] += times(selector, value - e.next(j));
    let (mut a, mut b, mut c, mut d) = (e.at(19), e.at(20), e.at(21), e.at(22));
    if k != 0 {
        a = fifth(a + e.at(11));
    }
    if k == 1 {
        b = fifth(b + e.at(12));
        c = fifth(c + e.at(13));
        d = fifth(d + e.at(14));
    }
    if !wide {
        let t = (a + b) + c;
        lane(0, a + t);
        lane(1, b + t);
        if k == 2 {
            c = c + c;
        }
        lane(2, c + t);
    } else if k == 2 {
        let t = (a + b) + (c + d);
        lane(0, t + times(DIAG4[0], a));
        lane(1, t + times(DIAG4[1], b));
        lane(2, t + times(DIAG4[2], c));
        lane(3, t + times(DIAG4[3], d));
    } else {
        let r = (b + b) + (c + d);
        let l = (d + d) + (a + b);
        let m = times(FOUR, c + d) + l;
        let n = times(FOUR, a + b) + r;
        lane(0, l + n);
        lane(1, n);
        lane(2, r + m);
        lane(3, m);
    }
}

/// Arithmetic gate (qM a b + qL a + qR b + qO c + qC minus the public polynomial, columns 0 to 4) combined with the
/// four Poseidon2 lane sums in powers of the challenge (Yul `gate`).
fn gate(e: &Openings, pi: Fr, alpha: Fr) -> Fr {
    let mut s = e.at(4) - pi;
    s += times(e.at(0), times(e.at(19), e.at(20)));
    let mut lanes = [ZERO; 4];
    for i in 0..3 {
        s += times(e.at(i + 1), e.at(i + 19));
        pose(e, &mut lanes, i, false);
        pose(e, &mut lanes, i, true);
    }
    for lane in lanes.iter().rev() {
        s = times(s, alpha) + lane;
    }
    s
}

/// Copy-constraint transition at z (Yul `permutation`): the product column times the wire terms labelled z * 7^i, minus
/// the product column at the next row times the wire terms labelled by the permutation columns 15 to 18.
fn permutation(e: &Openings, mut z: Fr, beta: Fr, gamma: Fr) -> Fr {
    let mut u = e.at(24);
    let mut v = e.next(4);
    for i in 0..4 {
        let f = gamma + e.at(19 + i);
        u = times(u, f + times(beta, z));
        v = times(v, f + times(beta, e.at(15 + i)));
        z = times(z, SEVEN);
    }
    u - v
}

/// Quotient identity at z (Yul `relation`): alpha^2 times the gate relation plus alpha times the permutation transition
/// plus the row-zero term, equal to the quotient (its six chunks, columns 25 to 30) times (z^8192 - 1). Reject 7.
fn relation(public: &[Fr; 8], e: &Openings, z: Fr, beta: Fr, gamma: Fr, alpha: Fr) -> Result<(), Reject> {
    let (pi, l0, v) = public_eval(public, z)?;
    let mut u = times(alpha, gate(e, pi, alpha)) + permutation(e, z, beta, gamma);
    u = times(alpha, u) + times(l0, e.at(24) - ONE);
    let mut q = ZERO;
    for i in (25..31).rev() {
        q = times(q, v + ONE) + e.at(i);
    }
    if u != times(q, v) {
        return Err(Reject::Quotient);
    }
    Ok(())
}

/// Checks one garnish v2 packet against its eight public words `[root, asset, nf0, nf1, out0, out1, publicOut,
/// extHash]`, as the on-chain program does for the calldata `pub_words || packet`: `Ok(())` where the program returns
/// 1, `Err` with the program's reject code where it reverts.
pub fn verify(pub_words: &[[u8; 32]; 8], packet: &[u8]) -> Result<(), Reject> {
    let mut v = Verifier {
        public: pub_words,
        packet,
        // The siblings start after the 32 query blocks.
        cursor: 32 * (WORD_QUERIES + QUERIES * BLOCK_WORDS),
        cache: vec![[0u8; 32]; 7 * CACHE_NODES],
    };

    // Public words, openings and tail coefficients must be canonical.
    let mut public = [ZERO; 8];
    for (i, w) in public.iter_mut().enumerate() {
        *w = element(&v.word(i))?;
    }
    let mut openings = Openings([ZERO; OPENINGS]);
    for (i, w) in openings.0.iter_mut().enumerate() {
        *w = element(&v.word(WORD_OPENINGS + i))?;
    }
    let mut tail = [ZERO; TAIL];
    for (i, w) in tail.iter_mut().enumerate() {
        *w = element(&v.word(WORD_TAIL + i))?;
    }

    // Transcript: the statement (fixed-table root, query count, public words); the witness root, then the two
    // permutation challenges; the permutation root, then alpha; the quotient root, then z.
    let mut statement = Sha256::new();
    statement.update(FIXED_ROOT);
    statement.update(word_of_usize(QUERIES));
    for w in pub_words {
        statement.update(w);
    }
    statement.update([1u8]);
    tick!(sha256_calls, 1);
    tick!(sha256_blocks, (321 + 8) / 64 + 1);
    let mut s: [u8; 32] = statement.finalize().into();
    s = v.absorb(&s, WORD_ROOTS, 1, 2);
    let beta = reduce(&digest(&s, 1, 10));
    let gamma = reduce(&digest(&s, 2, 11));
    s = v.absorb(&s, WORD_ROOTS + 1, 1, 3);
    let alpha = reduce(&s);
    s = v.absorb(&s, WORD_ROOTS + 2, 1, 4);
    let z = reduce(&s);

    // Constraint relation at z.
    relation(&public, &openings, z, beta, gamma, alpha)?;

    // The openings give the batching challenge; the three FRI roots give the fold challenges.
    s = v.absorb(&s, WORD_OPENINGS, OPENINGS, 5);
    let rho = reduce(&s);
    let mut weights = [ONE; 67];
    for j in 1..67 {
        weights[j] = times(weights[j - 1], rho);
    }
    let mut challenges = [ZERO; 3];
    for (j, c) in challenges.iter_mut().enumerate() {
        s = v.absorb(&s, WORD_FRI_ROOTS + j, 1, 6 + j as u8);
        *c = reduce(&s);
    }

    // The tail joins the transcript, then the grind: the nonce must be below 2^64 (reject 5) and the state after it
    // must have 23 leading zero bits (reject 13). That state seeds the query indices.
    s = v.absorb(&s, WORD_TAIL, TAIL, 9);
    if v.word(WORD_NONCE)[..24].iter().any(|b| *b != 0) {
        return Err(Reject::NonCanonical);
    }
    s = v.absorb(&s, WORD_NONCE, 1, 13);
    if s[0] != 0 || s[1] != 0 || s[2] >> 1 != 0 {
        return Err(Reject::Grind);
    }

    // Yul `prepareBatch`: the weighted openings, then for each query its index (the low 18 bits of the digest of the
    // seed, the query number and tag 12), its point, and the inverse of (x - z)(x - z * W) through one shared inversion.
    let mut at_z = ZERO;
    for i in 0..31 {
        at_z += times(openings.at(i), weights[i]);
    }
    let mut at_zw = ZERO;
    for i in 0..5 {
        at_zw += times(openings.next(i), weights[62 + i]);
    }
    let zw = times(z, W);
    let mut queries = [Query { index: 0, point: ZERO, inverse: ZERO }; QUERIES];
    let mut products = [ZERO; QUERIES];
    let mut acc = ONE;
    for (j, q) in queries.iter_mut().enumerate() {
        let d = digest(&s, j, 12);
        q.index = (usize::from(d[29] & 3) << 16) | (usize::from(d[30]) << 8) | usize::from(d[31]);
        q.point = times(SEVEN, power(ROOT, q.index));
        tick!(exponentiations, 1);
        products[j] = times(q.point - z, q.point - zw);
        q.inverse = acc;
        acc = times(acc, products[j]);
    }
    acc = inv(acc)?;
    for j in (0..QUERIES).rev() {
        queries[j].inverse = times(acc, queries[j].inverse);
        acc = times(acc, products[j]);
    }

    let batch = Batch { z, zw, weights, at_z, at_zw, challenges, tail };
    for (j, q) in queries.iter().enumerate() {
        v.query(&batch, WORD_QUERIES + BLOCK_WORDS * j, q)?;
    }

    // The packet must end exactly at the sibling cursor.
    if v.size() != v.cursor {
        return Err(Reject::Length);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decimal(x: Fr) -> String {
        x.into_bigint().to_string()
    }

    fn program() -> String {
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../garnish/garnish.yul")).expect("garnish.yul")
    }

    /// Every number of this port is a literal of the rendered program, and every long literal of the program's code is
    /// the modulus, the fixed root or one of this port's numbers.
    #[test]
    fn numbers_are_those_of_the_rendered_program() {
        let yul = program();
        let code: String = yul.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        let numbers = [INV_N, W, ROOT, INVROOT, INV7, HALF, SLOT_1, SLOT_2, SLOT_4, PAIR_1, PAIR_2, PAIR_3];
        let mut known: Vec<String> = numbers.iter().map(|x| decimal(*x)).collect();
        for d in known.iter() {
            assert!(code.contains(d.as_str()), "{d} is not in garnish.yul");
        }
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for d in DIAG4 {
            let h = format!("0x{}", hex(&word_of(d)));
            assert!(code.contains(&h), "{h} is not in garnish.yul");
            known.push(h);
        }
        let fixed = format!("0x{}", hex(&FIXED_ROOT));
        assert!(code.contains(&fixed));
        known.push(fixed);
        known.push(Fr::MODULUS.to_string());
        // literals of 30 characters or more in the code
        let mut literal = String::new();
        for ch in code.chars().chain(std::iter::once(' ')) {
            if ch.is_ascii_alphanumeric() {
                literal.push(ch);
                continue;
            }
            let numeric = literal.starts_with("0x") || literal.chars().all(|c| c.is_ascii_digit());
            if literal.len() >= 30 && numeric && literal != "0xffffffff" {
                assert!(known.contains(&literal), "garnish.yul has a number this port does not: {literal}");
            }
            literal.clear();
        }
    }

    /// The numbers are what render.py computes: roots of unity from the generator 7, inverses, one half.
    #[test]
    fn numbers_are_what_the_render_computes() {
        let root = |order: u64| {
            let mut e = (-ONE).into_bigint();
            e.divn(order.trailing_zeros());
            SEVEN.pow(e)
        };
        assert_eq!(W, root(8192));
        assert_eq!(ROOT, root(1 << 18));
        assert_eq!(INVROOT * ROOT, ONE);
        assert_eq!(INV7 * SEVEN, ONE);
        assert_eq!(INV_N * Fr::from(8192u64), ONE);
        assert_eq!(HALF + HALF, ONE);
        let w8 = root(8);
        assert_eq!(w8, ROOT.pow([1u64 << 15]));
        assert_eq!([SLOT_1, SLOT_2, SLOT_4], [w8, w8 * w8, -ONE]);
        assert_eq!(PAIR_1 * w8, ONE);
        assert_eq!([PAIR_2, PAIR_3], [PAIR_1 * PAIR_1, PAIR_1 * PAIR_1 * PAIR_1]);
    }

    /// The two codes no input of the tests reaches through `verify`: z in the trace domain (6) and an inverse of zero (2).
    #[test]
    fn the_trace_domain_and_a_zero_inverse_are_refused() {
        for k in [0usize, 1, 7, 8, 4096, 8191] {
            assert_eq!(public_eval(&[ONE; 8], power(W, k)).unwrap_err(), Reject::TraceDomain, "W^{k}");
        }
        assert!(public_eval(&[ONE; 8], SEVEN).is_ok());
        assert_eq!(inv(ZERO), Err(Reject::InverseOfZero));
        assert_eq!(inv(SEVEN), Ok(INV7));
    }

    #[test]
    fn reduce_is_the_remainder() {
        let mut word = [0xffu8; 32];
        for i in 0..64u8 {
            word[usize::from(i) % 32] = word[usize::from(i) % 32].wrapping_mul(31).wrapping_add(i);
            assert_eq!(reduce(&word), Fr::from_be_bytes_mod_order(&word));
            assert_eq!(is_canonical(&word), word_of(reduce(&word)) == word);
        }
        let mut p = word_of(-ONE);
        assert!(is_canonical(&p) && element(&p).is_ok());
        p[31] += 1;
        assert!(!is_canonical(&p));
        assert_eq!(element(&p), Err(Reject::NonCanonical));
        assert_eq!(reduce(&p), ZERO);
        assert_eq!(reduce(&[0xff; 32]), Fr::from_be_bytes_mod_order(&[0xff; 32]));
    }
}
