//! The statement's one long pass, `r_sum`, on the two operations a proof system has cheap: SHA-256's two steps on a
//! block of words kept in place, and a multiplication modulo a 256-bit number.
//!
//! `r_sum` is a hash a pair of unknowns and a multiplication an unknown. Written on the field's own arithmetic and a
//! hash's usual interface, a proof's program spends over a thousand steps an unknown on it: the hash's buffer is
//! filled, padded and turned over a block, and a field multiplication is some two hundred steps, twice an unknown.
//! Here the block's sixteen words stay where they are (only the block's number changes), the sum is kept as four
//! plain limbs, a multiplication is one call, and adding r is an addition of one limb. Under SP1 the two operations
//! are its precompiles; anywhere else they are the plain code below, which does what SP1's executor does for them, so
//! that the tests of the library run this same pass and hold it to `r_sum`'s.
//!
//! It applies to a field of four limbs with a modulus of at most 255 bits (so that a sum below the modulus plus an r
//! is below 2^256) and a range below 2^62 (so that an r is one limb and two of them are one limb).
use ark_ff::PrimeField;

/// SHA-256's first state, a word a slot
const IV: [u64; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// whether this pass is `r_sum`'s for the field and the range
pub fn applies<F: PrimeField>(g: u64) -> bool {
    F::MODULUS.as_ref().len() == 4 && F::MODULUS_BIT_SIZE <= 255 && g != 0 && g < 1 << 62
}

/// SP1's precompiles: SHA-256's extension of sixteen words to sixty-four and its compression into a state, each word
/// in the low half of a 64-bit slot, and x <- x y mod p for y and p next to each other, in little-endian limbs
#[cfg(all(target_os = "zkvm", target_vendor = "succinct"))]
pub mod op {
    extern "C" {
        fn syscall_sha256_extend(w: *mut [u64; 64]);
        fn syscall_sha256_compress(w: *mut [u64; 64], state: *mut [u64; 8]);
        fn syscall_uint256_mulmod(x: *mut [u64; 4], y: *const [u64; 4]);
    }
    /// h <- h + the compression of h and the block in w[..16]; w[16..] is overwritten
    #[inline(always)]
    pub fn sha(w: &mut [u64; 64], h: &mut [u64; 8]) { unsafe { syscall_sha256_extend(w); syscall_sha256_compress(w, h); } }
    /// x <- x y mod p, for yp = y then p; x and y are below p here
    #[inline(always)]
    pub fn mulmod(x: &mut [u64; 4], yp: &[u64; 8]) { unsafe { syscall_uint256_mulmod(x, yp.as_ptr().cast()); } }
}

/// The same two operations in plain code, as SP1's executor computes them.
#[cfg(not(all(target_os = "zkvm", target_vendor = "succinct")))]
pub mod op {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    /// h <- h + the compression of h and the block in w[..16]; w[16..] is overwritten
    pub fn sha(w: &mut [u64; 64], h: &mut [u64; 8]) {
        for i in 16..64 {
            let (a, b) = (w[i - 15] as u32, w[i - 2] as u32);
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = s1.wrapping_add(w[i - 16] as u32).wrapping_add(s0).wrapping_add(w[i - 7] as u32) as u64;
        }
        let mut v: [u32; 8] = core::array::from_fn(|i| h[i] as u32);
        for i in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i] as u32);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            v = [t1.wrapping_add(s0.wrapping_add(maj)), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for i in 0..8 { h[i] = (h[i] as u32).wrapping_add(v[i]) as u64; }
    }
    /// x <- x y mod p, for yp = y then p, with x and y below p (all this pass asks of it): y's bits from the top, a
    /// doubling a bit and an addition of x where the bit is set
    pub fn mulmod(x: &mut [u64; 4], yp: &[u64; 8]) {
        let (y, p): ([u64; 4], [u64; 4]) = (yp[..4].try_into().unwrap(), yp[4..].try_into().unwrap());
        assert!(super::lt(x, &p) && super::lt(&y, &p), "both factors below the modulus");
        let add = |a: &[u64; 4], b: &[u64; 4]| {
            let (mut s, mut carry) = ([0u64; 4], 0u128);
            for i in 0..4 { let t = a[i] as u128 + b[i] as u128 + carry; s[i] = t as u64; carry = t >> 64; }
            if carry == 1 || !super::lt(&s, &p) { super::sub(&mut s, &p); }
            s
        };
        let mut acc = [0u64; 4];
        for bit in (0..256).rev() {
            acc = add(&acc, &acc);
            if (y[bit / 64] >> (bit % 64)) & 1 == 1 { acc = add(&acc, x); }
        }
        *x = acc;
    }
}

/// a < b, as numbers of four limbs
pub fn lt(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() { if a[i] != b[i] { return a[i] < b[i]; } }
    false
}
/// a <- a - b modulo 2^256
pub fn sub(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut borrow = false;
    for i in 0..4 {
        let (d, o1) = a[i].overflowing_sub(b[i]);
        let (d, o2) = d.overflowing_sub(borrow as u64);
        a[i] = d; borrow = o1 | o2;
    }
}

/// acc <- acc + r mod p, for acc below p and p below 2^255: one limb's addition, a carry now and then, and p taken
/// off when the sum reaches it, which the top limb alone rules out all but never
#[inline(always)]
pub fn add_small(acc: &mut [u64; 4], r: u64, p: &[u64; 4]) {
    let (s, carry) = acc[0].overflowing_add(r);
    acc[0] = s;
    if carry { for limb in acc[1..].iter_mut() { let (s, carry) = limb.overflowing_add(1); *limb = s; if !carry { break; } } }
    if acc[3] >= p[3] && !lt(acc, p) { sub(acc, p); }
}

/// one value of the stream onto {2..g+1}, as `r_of`: the half's 128 bits are hi then lo
#[inline(always)]
pub fn map(hi: u64, lo: u64, g: u64) -> u64 {
    let t = (lo as u128 * g as u128) >> 64;
    2 + ((hi as u128 * g as u128 + t) >> 64) as u64
}

/// the stream's blocks under one key: the block's sixteen words, of which only the block's number changes
pub struct Blocks { w: [u64; 64] }
impl Blocks {
    /// the block of `r_block`: the key's eight words, the number's two, SHA-256's padding of a 40-byte message
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u64; 64];
        for (x, c) in w.iter_mut().zip(key.chunks(4)) { *x = u32::from_be_bytes(c.try_into().unwrap()) as u64; }
        w[10] = 0x8000_0000; w[15] = 320;
        Blocks { w }
    }
    /// block m's two halves, each hi then lo
    #[inline(always)]
    pub fn at(&mut self, m: u64) -> [u64; 4] {
        self.w[8] = m >> 32; self.w[9] = m & 0xffff_ffff;
        let mut h = IV;
        op::sha(&mut self.w, &mut h);
        [h[0] << 32 | h[1], h[2] << 32 | h[3], h[4] << 32 | h[5], h[6] << 32 | h[7]]
    }
}

/// `r_sum` for the stream's key: the same values in the same order, the last block apart (it holds r* and, for an odd
/// N, r_N), then two values a block down to the first
pub fn r_sum<F: PrimeField>(key: &[u8; 32], g: u64, n: usize, sigma: F) -> F {
    assert!(applies::<F>(g), "a field of four limbs below 2^255 and a range below 2^62");
    let limbs = |x: F::BigInt| -> [u64; 4] { x.as_ref().try_into().expect("four limbs") };
    let (s, p) = (limbs(sigma.into_bigint()), limbs(F::MODULUS));
    let sp = [s[0], s[1], s[2], s[3], p[0], p[1], p[2], p[3]];
    let mut blocks = Blocks::new(key);
    let count = (n + 2) / 2;
    let last = blocks.at(count as u64 - 1);
    let (star, mut acc, mut total) = if n % 2 == 0 { (map(last[0], last[1], g), [0u64; 4], 0u128) } else {
        let r = map(last[0], last[1], g);
        (map(last[2], last[3], g), [r, 0, 0, 0], r as u128)
    };
    for m in (0..count as u64 - 1).rev() {
        let v = blocks.at(m);
        let (r1, r0) = (map(v[2], v[3], g), map(v[0], v[1], g));
        op::mulmod(&mut acc, &sp); add_small(&mut acc, r1, &p);
        op::mulmod(&mut acc, &sp); add_small(&mut acc, r0, &p);
        total += (r1 + r0) as u128;
    }
    let mut bytes = [0u8; 32];
    for (b, x) in bytes.chunks_mut(8).zip(acc) { b.copy_from_slice(&x.to_le_bytes()); }
    F::from_le_bytes_mod_order(&bytes) * sigma + F::from(super::r_zero(n, g, star as u128, total))
}
