// SPDX-License-Identifier: ISC
//! BLAKE-256 (the SHA-3 finalist, 14 rounds) — NOT BLAKE2/BLAKE3.
//!
//! Decred hashes *everything* with this: transaction IDs, sighashes, address
//! Hash160 (`ripemd160(blake256(x))`) and the base58check checksum
//! (`blake256(blake256(x))[..4]`). It is the single most load-bearing
//! primitive in this crate, so it is vendored here and pinned by known-answer
//! vectors generated from dcrd's `crypto/blake256` Go package for every
//! padding path (see the test module), plus the transitive dcrd address/HD
//! reference vectors in `tests/vectors.rs`.
//!
//! Reference: dcrd `crypto/blake256` (Go), original BLAKE spec.

/// Digest length in bytes.
pub const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;

#[rustfmt::skip]
const IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

// Fractional bits of pi — the BLAKE round constants.
#[rustfmt::skip]
const C: [u32; 16] = [
    0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344,
    0xa409_3822, 0x299f_31d0, 0x082e_fa98, 0xec4e_6c89,
    0x4528_21e6, 0x38d0_1377, 0xbe54_66cf, 0x34e9_0c6c,
    0xc0ac_29b7, 0xc97c_50dd, 0x3f84_d5b5, 0xb547_0917,
];

#[rustfmt::skip]
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[derive(Clone)]
struct Blake256Core {
    h: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    /// Message bits compressed so far (full blocks only).
    compressed_bits: u64,
}

impl Blake256Core {
    fn new() -> Self {
        Blake256Core {
            h: IV,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            compressed_bits: 0,
        }
    }

    fn wipe(&mut self) {
        use zeroize::Zeroize;
        // `buf` holds raw message bytes and `h` the chaining state. `buf_len` and
        // `compressed_bits` are lengths, not secrets, and each extra `zeroize`
        // emits its own compiler fence — measurably so on short inputs, which is
        // most of what this crate hashes — so they are left alone.
        self.buf.zeroize();
        self.h.zeroize();
    }

    fn update<const WIPE: bool>(&mut self, mut data: &[u8]) {
        // Top up a partially filled buffer first.
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                self.compressed_bits += (BLOCK_LEN as u64) * 8;
                compress_block::<WIPE>(&mut self.h, &self.buf, self.compressed_bits);
                self.buf_len = 0;
            }
            if data.is_empty() {
                // Everything fit in the buffer; don't let the remainder logic
                // below clobber buf_len.
                return;
            }
        }

        // Full blocks straight from the input without staging copies or
        // unconditional zeroize fences when `data.len() < BLOCK_LEN`.
        let mut chunks = data.chunks_exact(BLOCK_LEN);
        for blk in &mut chunks {
            self.compressed_bits += (BLOCK_LEN as u64) * 8;
            let block: &[u8; BLOCK_LEN] = blk.try_into().unwrap();
            compress_block::<WIPE>(&mut self.h, block, self.compressed_bits);
        }

        let rem = chunks.remainder();
        self.buf[..rem.len()].copy_from_slice(rem);
        self.buf_len = rem.len();
    }

    fn update_zeros<const WIPE: bool>(&mut self, mut count: usize) {
        if count == 0 {
            return;
        }
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(count);
            self.buf[self.buf_len..self.buf_len + take].fill(0);
            self.buf_len += take;
            count -= take;
            if self.buf_len == BLOCK_LEN {
                self.compressed_bits += (BLOCK_LEN as u64) * 8;
                compress_block::<WIPE>(&mut self.h, &self.buf, self.compressed_bits);
                self.buf_len = 0;
            }
            if count == 0 {
                return;
            }
        }

        const ZERO_WORDS: [u32; 16] = [0u32; 16];
        while count >= BLOCK_LEN {
            self.compressed_bits += (BLOCK_LEN as u64) * 8;
            compress_words(&mut self.h, &ZERO_WORDS, self.compressed_bits);
            count -= BLOCK_LEN;
        }

        if count > 0 {
            self.buf[..count].fill(0);
            self.buf_len = count;
        }
    }

    fn finalize_in_place<const WIPE: bool>(&mut self) -> [u8; OUT_LEN] {
        let rem = self.buf_len;
        let total_bits = self.compressed_bits + (rem as u64) * 8;

        // Padding: 0x80, zeros, a 0x01 terminator bit before the 64-bit BE
        // length. If the remainder leaves no room for the 9 trailing bytes,
        // emit two blocks.
        let mut last = [0u8; BLOCK_LEN];
        last[..rem].copy_from_slice(&self.buf[..rem]);
        last[rem] = 0x80;

        if rem <= 55 {
            // Single final block holds data bits + length.
            last[55] |= 0x01;
            last[56..].copy_from_slice(&total_bits.to_be_bytes());
            // The counter must reflect the message bits in THIS block: zero
            // for a padding-only block (message was a multiple of 64 bytes).
            let counter = if rem == 0 && total_bits != 0 {
                0
            } else {
                total_bits
            };
            compress_block::<WIPE>(&mut self.h, &last, counter);
            if WIPE {
                use zeroize::Zeroize;
                last.zeroize();
            }
        } else {
            // First padding block carries the remaining data bits (counter =
            // total), second block is length-only (counter = 0).
            compress_block::<WIPE>(&mut self.h, &last, total_bits);
            if WIPE {
                use zeroize::Zeroize;
                last.zeroize();
            }
            let mut tail = [0u8; BLOCK_LEN];
            tail[55] |= 0x01;
            tail[56..].copy_from_slice(&total_bits.to_be_bytes());
            compress_block::<WIPE>(&mut self.h, &tail, 0);
            if WIPE {
                use zeroize::Zeroize;
                tail.zeroize();
            }
        }

        digest_from_words(&self.h)
    }
}

/// Incremental BLAKE-256 hasher.
///
/// ```
/// let mut h = dcr_rs::blake256::Blake256::new();
/// h.update(b"hello ");
/// h.update(b"world");
/// assert_eq!(h.finalize(), dcr_rs::blake256::sum256(b"hello world"));
/// ```
#[derive(Clone)]
pub struct Blake256 {
    core: Blake256Core,
}

impl Default for Blake256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Wipe the hasher state on drop.
///
/// `update` copies message bytes into `buf`, so hashing secret material — which
/// this crate does, e.g. the buffer holding a raw scalar in
/// `hd::serialize_ext_key` — would otherwise leave up to 64 bytes of it behind
/// in freed memory, quietly undercutting the explicit `zeroize` calls in
/// [`crate::hd`]. This covers the hasher's own state; the round function's
/// locals live in registers/stack that Rust gives no way to scrub.
impl Drop for Blake256 {
    fn drop(&mut self) {
        self.core.wipe();
    }
}

impl Blake256 {
    /// Fresh hasher state.
    pub fn new() -> Self {
        Blake256 {
            core: Blake256Core::new(),
        }
    }

    /// Absorb message bytes. May be called any number of times.
    pub fn update(&mut self, data: &[u8]) {
        self.core.update::<true>(data);
    }

    /// Consume the hasher and return the 32-byte digest.
    pub fn finalize(mut self) -> [u8; OUT_LEN] {
        self.core.finalize_in_place::<true>()
    }
}

/// Non-wiping incremental BLAKE-256 hasher for strictly public data
/// (transaction prefixes, sighash witness commitments).
#[derive(Clone)]
pub(crate) struct PublicBlake256 {
    core: Blake256Core,
}

impl PublicBlake256 {
    pub(crate) fn new() -> Self {
        PublicBlake256 {
            core: Blake256Core::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.core.update::<false>(data);
    }

    pub(crate) fn update_zeros(&mut self, count: usize) {
        self.core.update_zeros::<false>(count);
    }

    pub(crate) fn finalize(mut self) -> [u8; OUT_LEN] {
        self.core.finalize_in_place::<false>()
    }
}

/// Compress one 64-byte block into `h`. `counter` is the total message bit
/// length this block commits to (0 for a padding-only final block — the BLAKE
/// edge case). When `WIPE` is true, zeroizes the unpacked message-word buffer
/// `m` on exit so secret-hashing paths do not leave message words on the stack.
#[inline]
fn compress_block<const WIPE: bool>(h: &mut [u32; 8], block: &[u8; BLOCK_LEN], counter: u64) {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = read_be_u32(block, i * 4);
    }
    compress_words(h, &m, counter);
    if WIPE {
        use zeroize::Zeroize;
        m.zeroize();
    }
}

/// Compress 16 big-endian message words into `h`.
///
/// The fourteen rounds are unrolled with each round's permutation row bound as
/// a constant so message and round-constant indices are compile-time constants,
/// while `#[inline(never)]` keeps a single copy in `.text` across `Blake256`,
/// `sum256`, `sum256_33`, and `sum256_68` for flash-constrained `no_std`
/// targets.
#[inline(never)]
fn compress_words(h: &mut [u32; 8], m: &[u32; 16], counter: u64) {
    let t0 = counter as u32;
    let t1 = (counter >> 32) as u32;

    // salt is always zero in Decred's usage.
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
    ] = *h;
    let mut v8 = C[0];
    let mut v9 = C[1];
    let mut v10 = C[2];
    let mut v11 = C[3];
    let mut v12 = C[4] ^ t0;
    let mut v13 = C[5] ^ t0;
    let mut v14 = C[6] ^ t1;
    let mut v15 = C[7] ^ t1;

    macro_rules! g {
        ($a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $y:expr) => {
            $a = $a.wrapping_add($b).wrapping_add($x);
            $d = ($d ^ $a).rotate_right(16);
            $c = $c.wrapping_add($d);
            $b = ($b ^ $c).rotate_right(12);
            $a = $a.wrapping_add($b).wrapping_add($y);
            $d = ($d ^ $a).rotate_right(8);
            $c = $c.wrapping_add($d);
            $b = ($b ^ $c).rotate_right(7);
        };
    }

    #[rustfmt::skip]
    macro_rules! round {
        ($r:expr) => {{
            const S: &[usize; 16] = &SIGMA[$r];
            g!(v0, v4, v8,  v12, m[S[0]]  ^ C[S[1]],  m[S[1]]  ^ C[S[0]]);
            g!(v1, v5, v9,  v13, m[S[2]]  ^ C[S[3]],  m[S[3]]  ^ C[S[2]]);
            g!(v2, v6, v10, v14, m[S[4]]  ^ C[S[5]],  m[S[5]]  ^ C[S[4]]);
            g!(v3, v7, v11, v15, m[S[6]]  ^ C[S[7]],  m[S[7]]  ^ C[S[6]]);
            g!(v0, v5, v10, v15, m[S[8]]  ^ C[S[9]],  m[S[9]]  ^ C[S[8]]);
            g!(v1, v6, v11, v12, m[S[10]] ^ C[S[11]], m[S[11]] ^ C[S[10]]);
            g!(v2, v7, v8,  v13, m[S[12]] ^ C[S[13]], m[S[13]] ^ C[S[12]]);
            g!(v3, v4, v9,  v14, m[S[14]] ^ C[S[15]], m[S[15]] ^ C[S[14]]);
        }};
    }

    round!(0);
    round!(1);
    round!(2);
    round!(3);
    round!(4);
    round!(5);
    round!(6);
    round!(7);
    round!(8);
    round!(9);
    round!(0);
    round!(1);
    round!(2);
    round!(3);

    h[0] ^= v0 ^ v8;
    h[1] ^= v1 ^ v9;
    h[2] ^= v2 ^ v10;
    h[3] ^= v3 ^ v11;
    h[4] ^= v4 ^ v12;
    h[5] ^= v5 ^ v13;
    h[6] ^= v6 ^ v14;
    h[7] ^= v7 ^ v15;
}

#[inline(always)]
fn read_be_u32(slice: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
    ])
}

#[inline(always)]
fn digest_from_words(h: &[u32; 8]) -> [u8; OUT_LEN] {
    let mut out = [0u8; OUT_LEN];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// One-shot BLAKE-256 over a public 33-byte compressed public key without
/// staging through a `Blake256` struct or zeroizing public key bytes.
pub(crate) fn sum256_33(data: &[u8; 33]) -> [u8; OUT_LEN] {
    let mut h = IV;
    let m = [
        read_be_u32(data, 0),
        read_be_u32(data, 4),
        read_be_u32(data, 8),
        read_be_u32(data, 12),
        read_be_u32(data, 16),
        read_be_u32(data, 20),
        read_be_u32(data, 24),
        read_be_u32(data, 28),
        u32::from_be_bytes([data[32], 0x80, 0, 0]),
        0,
        0,
        0,
        0,
        0x0000_0001,
        0,
        33 * 8,
    ];
    compress_words(&mut h, &m, 33 * 8);
    digest_from_words(&h)
}

/// One-shot BLAKE-256 over a public 68-byte final sighash preimage
/// (`LE32(hashType) ‖ prefixHash ‖ witnessHash`).
pub(crate) fn sum256_68(data: &[u8; 68]) -> [u8; OUT_LEN] {
    let mut h = IV;
    let mut m0 = [0u32; 16];
    for (i, word) in m0.iter_mut().enumerate() {
        *word = read_be_u32(data, i * 4);
    }
    compress_words(&mut h, &m0, 512);
    let m1 = [
        read_be_u32(data, 64),
        0x8000_0000,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x0000_0001,
        0,
        68 * 8,
    ];
    compress_words(&mut h, &m1, 68 * 8);
    digest_from_words(&h)
}

/// One-shot double BLAKE-256 checksum (`blake256(blake256(data))[..4]`) over a
/// public 22-byte address body (`2-byte prefix || 20-byte hash160`), skipping
/// intermediate byte serialization and secret-wiping fences.
pub(crate) fn sum256d_22(data: &[u8; 22]) -> [u8; 4] {
    let mut h1 = IV;
    let m1 = [
        read_be_u32(data, 0),
        read_be_u32(data, 4),
        read_be_u32(data, 8),
        read_be_u32(data, 12),
        read_be_u32(data, 16),
        u32::from_be_bytes([data[20], data[21], 0x80, 0]),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x0000_0001,
        0,
        22 * 8,
    ];
    compress_words(&mut h1, &m1, 22 * 8);

    let mut h2 = IV;
    let m2 = [
        h1[0],
        h1[1],
        h1[2],
        h1[3],
        h1[4],
        h1[5],
        h1[6],
        h1[7],
        0x8000_0000,
        0,
        0,
        0,
        0,
        0x0000_0001,
        0,
        32 * 8,
    ];
    compress_words(&mut h2, &m2, 32 * 8);
    h2[0].to_be_bytes()
}

fn sum256_impl<const WIPE: bool>(data: &[u8]) -> [u8; OUT_LEN] {
    let len = data.len();
    if len <= 55 {
        let mut h = IV;
        let mut last = [0u8; BLOCK_LEN];
        last[..len].copy_from_slice(data);
        last[len] = 0x80;
        last[55] |= 0x01;
        let total_bits = (len as u64) * 8;
        last[56..].copy_from_slice(&total_bits.to_be_bytes());
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = read_be_u32(&last, i * 4);
        }
        compress_words(&mut h, &m, total_bits);
        let out = digest_from_words(&h);
        if WIPE {
            use zeroize::Zeroize;
            last.zeroize();
            m.zeroize();
            h.zeroize();
        }
        return out;
    }
    if len <= 119 {
        let mut h = IV;
        let total_bits = (len as u64) * 8;
        if len < 64 {
            let mut b0 = [0u8; BLOCK_LEN];
            b0[..len].copy_from_slice(data);
            b0[len] = 0x80;
            let mut m0 = [0u32; 16];
            for (i, word) in m0.iter_mut().enumerate() {
                *word = read_be_u32(&b0, i * 4);
            }
            compress_words(&mut h, &m0, total_bits);
            let tail = [
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0x0000_0001,
                0,
                total_bits as u32,
            ];
            compress_words(&mut h, &tail, 0);
            if WIPE {
                use zeroize::Zeroize;
                b0.zeroize();
                m0.zeroize();
            }
        } else {
            let mut m0 = [0u32; 16];
            for (i, word) in m0.iter_mut().enumerate() {
                *word = read_be_u32(data, i * 4);
            }
            compress_words(&mut h, &m0, 512);
            let rem = len - 64;
            let mut b1 = [0u8; BLOCK_LEN];
            b1[..rem].copy_from_slice(&data[64..]);
            b1[rem] = 0x80;
            b1[55] |= 0x01;
            b1[56..].copy_from_slice(&total_bits.to_be_bytes());
            let mut m1 = [0u32; 16];
            for (i, word) in m1.iter_mut().enumerate() {
                *word = read_be_u32(&b1, i * 4);
            }
            let counter = if rem == 0 { 0 } else { total_bits };
            compress_words(&mut h, &m1, counter);
            if WIPE {
                use zeroize::Zeroize;
                m0.zeroize();
                b1.zeroize();
                m1.zeroize();
            }
        }
        let out = digest_from_words(&h);
        if WIPE {
            use zeroize::Zeroize;
            h.zeroize();
        }
        return out;
    }
    if WIPE {
        let mut st = Blake256::new();
        st.update(data);
        st.finalize()
    } else {
        let mut st = PublicBlake256::new();
        st.update(data);
        st.finalize()
    }
}

/// One-shot BLAKE-256.
///
/// Short inputs (`<= 119` bytes, covering addresses, compressed keys, extended
/// keys, and small witness hashes) bypass the incremental `Blake256` state
/// while preserving the same zeroize-on-exit discipline for buffers and
/// chaining state because callers hash secret material (such as `dprv` keys in
/// [`crate::hd`]) through this function.
pub fn sum256(data: &[u8]) -> [u8; OUT_LEN] {
    sum256_impl::<true>(data)
}

/// One-shot BLAKE-256 for strictly public wire/address bytes, avoiding
/// volatile zeroize fences on public payloads.
pub(crate) fn sum256_public(data: &[u8]) -> [u8; OUT_LEN] {
    sum256_impl::<false>(data)
}

/// `blake256(blake256(x))` — used by the base58check checksum. Not by the txid:
/// [`crate::tx::MsgTx::tx_hash`] is a single `blake256` over the prefix.
pub fn sum256d(data: &[u8]) -> [u8; OUT_LEN] {
    use zeroize::Zeroize;
    let mut first = sum256(data);
    let out = sum256(&first);
    first.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Known-answer vectors generated from dcrd's `crypto/blake256` Go package
    /// over the pattern `data[i] = i as u8`. Lengths chosen to hit every
    /// padding path: empty, short, the 55/56 single-vs-double padding-block
    /// boundary, exact block multiples, and multi-block messages.
    const DCRD_KATS: &[(usize, &str)] = &[
        (
            0,
            "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a",
        ),
        (
            1,
            "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87",
        ),
        (
            32,
            "7b436b39de7d670e0cfe96d08f3c7651897d2502d71b37f031566e2bacbf4d16",
        ),
        (
            54,
            "6df0b232d9b4e86db83389705549c7f562b0700f7832d8a45062c7a87f550b59",
        ),
        (
            55,
            "d7ec78bc615d99e41d371cf6401449969144b5f789bde014a9aeafd8987257f2",
        ),
        (
            56,
            "26ca422697c9fabc642129b1a5669be07fb0a3c31f14f1c7859e048ad5958e44",
        ),
        (
            57,
            "dc195afd20d35ee995b7ccc090ff139b6ca0782ff7188acfb08c9420ad71daa3",
        ),
        (
            63,
            "cfce445066d35322557b432540bd2f0af4caf9f426568236d9944426a5df792a",
        ),
        (
            64,
            "4432b2c1e983b0c326583516920f3949c2acf5d85a99353601228cab40c867bc",
        ),
        (
            65,
            "106cdd00dc14e257b1130d026b9fcc2c5ecbaae08fec13af0002ad6054c7bbd5",
        ),
        (
            119,
            "7271691baf3f4ea7795006522897316eccd614816fa4fe10c546c11e882ac016",
        ),
        (
            120,
            "6b4831d9c2ab2403b17ce7063f804ce559db6951563678294acd9a0a418bab35",
        ),
        (
            121,
            "bf3937b82aa6021d6dc77a967f5ded0387ab11a1b325325c1eb098260655c76c",
        ),
        (
            127,
            "1446de0b1bc379c8b05fef5b9af281f322904af57c217351057cc955fd89d58a",
        ),
        (
            128,
            "70a7b33d6d251c06757362fa717d0b19ceb0ebdccf48300a98156b5bb6b8c9a5",
        ),
        (
            129,
            "e382768b94ee0f9e7539b78c6252dbd3dcf54bc53de9670a02d85b6fc92d7e76",
        ),
        (
            200,
            "c4d944c2b1c00a8ee627726b35d4cd7fe018de090bc637553cc782e25f974cba",
        ),
    ];

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    #[test]
    fn dcrd_generated_kats() {
        for &(n, want) in DCRD_KATS {
            assert_eq!(hex(&sum256(&pattern(n))), want, "one-shot, len {n}");
        }
    }

    #[test]
    fn incremental_matches_one_shot_for_every_split() {
        // Feed each KAT message in two pieces at every possible split point:
        // the buffered/full-block/remainder paths in update() all get hit.
        for &(n, want) in DCRD_KATS {
            let data = pattern(n);
            for split in 0..=n {
                let mut h = Blake256::new();
                h.update(&data[..split]);
                h.update(&data[split..]);
                assert_eq!(hex(&h.finalize()), want, "len {n}, split {split}");
            }
        }
    }

    #[test]
    fn incremental_byte_at_a_time() {
        let data = pattern(200);
        let mut h = Blake256::new();
        for b in &data {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), sum256(&data));
    }

    #[test]
    fn empty_string_kat() {
        // Canonical BLAKE-256 known-answer test.
        assert_eq!(
            hex(&sum256(b"")),
            "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a"
        );
    }

    #[test]
    fn single_zero_byte_kat() {
        assert_eq!(
            hex(&sum256(&[0u8])),
            "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87"
        );
    }

    #[test]
    fn short_sum256_and_fixed_helpers_match_incremental() {
        for n in 0..=140 {
            let data = pattern(n);
            let mut st = Blake256::new();
            st.update(&data);
            assert_eq!(sum256(&data), st.finalize(), "sum256 len={n}");
        }

        let pk33: [u8; 33] = core::array::from_fn(|i| (i * 17 + 3) as u8);
        let mut st = Blake256::new();
        st.update(&pk33);
        assert_eq!(sum256_33(&pk33), st.finalize());

        let pre68: [u8; 68] = core::array::from_fn(|i| (i * 29 + 7) as u8);
        let mut st = Blake256::new();
        st.update(&pre68);
        assert_eq!(sum256_68(&pre68), st.finalize());
    }

    #[test]
    fn counter_high_word_is_mixed_in() {
        // Preset compressed_bits above 2^32 so t1 != 0 in compression blocks.
        // Digests pinned against dcrd crypto/blake256 v1.1.0.
        const PRESET_BITS: u64 = 0x0123_4567_0000_0000;
        const WANT: &[(usize, &str)] = &[
            (
                100,
                "85a10ef230333bbbeac87954dcd32fdaaf688df953e5921ffc8ea735894e3903",
            ),
            (
                120,
                "a28af7595426f09407906dffba0872dbbcdfa3edba307da49830427c67ae62b6",
            ),
        ];
        for &(n, want) in WANT {
            let mut h = Blake256::new();
            h.core.compressed_bits = PRESET_BITS;
            h.update(&pattern(n));
            assert_eq!(hex(&h.finalize()), want, "preset counter, len {n}");
        }
    }

    #[test]
    fn public_helpers_and_update_zeros_match_wiping_blake256() {
        for n in 0..=260 {
            let data = pattern(n);
            assert_eq!(sum256_public(&data), sum256(&data), "sum256_public len {n}");
        }

        for seed in 0u8..8 {
            let mut body = [0u8; 22];
            for (i, b) in body.iter_mut().enumerate() {
                *b = seed.wrapping_mul(31).wrapping_add(i as u8);
            }
            let want = sum256d(&body);
            assert_eq!(sum256d_22(&body), want[..4]);
        }

        // Exercise every alignment of prefix + zeros + suffix in PublicBlake256::update_zeros.
        for prefix_len in [0usize, 1, 5, 55, 56, 63, 64, 65, 127] {
            let prefix = pattern(prefix_len);
            for zero_len in [0usize, 1, 2, 7, 55, 56, 63, 64, 65, 127, 128, 129, 195] {
                let mut ref_buf = prefix.clone();
                ref_buf.resize(prefix_len + zero_len, 0);
                ref_buf.extend_from_slice(b"tail!");

                let mut h = PublicBlake256::new();
                h.update(&prefix);
                h.update_zeros(zero_len);
                h.update(b"tail!");
                assert_eq!(
                    h.finalize(),
                    sum256(&ref_buf),
                    "prefix={prefix_len} zeros={zero_len}"
                );
            }
        }
    }
}
