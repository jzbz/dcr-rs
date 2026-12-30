// SPDX-License-Identifier: ISC
//! Decred hashing helpers built on BLAKE-256.
//!
//! * `hash160` = `ripemd160(blake256(x))` — the pubkey/script hash used in
//!   addresses (dcrd `txscript/stdaddr.Hash160`).
//! * base58check uses a **double-BLAKE256** checksum (`blake256(blake256)[..4]`),
//!   NOT Bitcoin's double-SHA256 (`github.com/decred/base58`).

use alloc::string::String;
use alloc::vec::Vec;

#[cfg(feature = "digest-011")]
use ripemd::{Digest, Ripemd160};
#[cfg(all(not(feature = "digest-011"), feature = "digest-010"))]
use ripemd_01::{Digest, Ripemd160};

use crate::Error;
use crate::blake256;

/// `ripemd160(blake256(buf))` → 20 bytes.
pub fn hash160(buf: &[u8]) -> [u8; 20] {
    let b = if let Ok(pk) = <&[u8; 33]>::try_from(buf) {
        blake256::sum256_33(pk)
    } else {
        blake256::sum256(buf)
    };
    let mut h = Ripemd160::new();
    h.update(b);
    let out = h.finalize();
    let mut r = [0u8; 20];
    r.copy_from_slice(&out);
    r
}

/// base58check-encode `[version_prefix || payload]` with a 4-byte
/// double-BLAKE256 checksum. `prefix` is the 2-byte Decred net/address ID.
pub fn check_encode(payload: &[u8], prefix: [u8; 2]) -> String {
    const STACK_MAX_PAYLOAD: usize = 58; // 2 + 58 + 4 = 64 B
    if payload.len() <= STACK_MAX_PAYLOAD {
        let mut buf = [0u8; 2 + STACK_MAX_PAYLOAD + 4];
        let body_len = 2 + payload.len();
        buf[..2].copy_from_slice(&prefix);
        buf[2..body_len].copy_from_slice(payload);
        let cksum = blake256::sum256d(&buf[..body_len]);
        buf[body_len..body_len + 4].copy_from_slice(&cksum[..4]);
        return bs58::encode(&buf[..body_len + 4]).into_string();
    }
    let mut buf = Vec::with_capacity(2 + payload.len() + 4);
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(payload);
    let cksum = blake256::sum256d(&buf);
    buf.extend_from_slice(&cksum[..4]);
    bs58::encode(buf).into_string()
}

/// Fast path for encoding a public 20-byte address hash (`2-byte prefix ||
/// 20-byte hash160 || 4-byte double-BLAKE256 checksum`) on the stack without
/// secret-wiping fences.
pub(crate) fn check_encode_20(hash: &[u8; 20], prefix: [u8; 2]) -> String {
    let mut body = [0u8; 22];
    body[..2].copy_from_slice(&prefix);
    body[2..22].copy_from_slice(hash);
    let cksum = blake256::sum256d_22(&body);
    let mut full = [0u8; 26];
    full[..22].copy_from_slice(&body);
    full[22..26].copy_from_slice(&cksum);
    bs58::encode(&full).into_string()
}

/// Longest base58 string this crate will decode.
///
/// Base58 decoding is quadratic in the input length, so an unbounded string is a
/// cheap way to stall a signer that decodes whatever a QR code contained — a
/// 128 KB string already costs seconds. Everything here is far shorter: an
/// address is ~35 characters and the longest, an 82-byte extended key, is 112.
pub const MAX_BASE58_LEN: usize = 128;

/// Base58-decode `s` into `buf`, returning how many bytes were written.
///
/// The buffer is the caller's rather than one `bs58` allocates, so that a
/// decode which fails part-way leaves nothing behind. `bs58`'s `into_vec` drops
/// its own buffer as it is when it meets a character outside the alphabet, and
/// by then that buffer holds the value of every character before the bad one:
/// for a `dprv…` with its last character mistyped, the chain code and all but a
/// few bits of the raw secret. On error `buf` is wiped here; on success it is
/// the caller's to wipe once the decoded bytes have been used.
///
/// `s` must already have passed the [`MAX_BASE58_LEN`] gate. A decode is never
/// longer than its input, so the buffer cannot then be too small.
pub(crate) fn decode_base58(s: &str, buf: &mut [u8; MAX_BASE58_LEN]) -> Result<usize, Error> {
    use zeroize::Zeroize;
    if s.len() > MAX_BASE58_LEN {
        buf.zeroize();
        return Err(Error::Parse);
    }
    match bs58::decode(s).onto(&mut buf[..]) {
        Ok(len) => Ok(len),
        Err(_) => {
            buf.zeroize();
            Err(Error::Base58)
        }
    }
}

/// Decode and verify a base58check string, returning `(2-byte prefix, payload)`.
///
/// Rejects anything longer than [`MAX_BASE58_LEN`] before decoding.
///
/// The decode buffer is wiped on every exit, a string that fails to decode
/// included. This decodes whatever it is handed, and a `dprv…` pasted where an
/// address belongs is valid base58check: all 82 bytes, raw secret included,
/// decode and pass the checksum before any caller gets to look at the prefix.
/// The returned payload is the caller's to wipe if it turns out not to be what
/// was expected.
pub fn check_decode(s: &str) -> Result<([u8; 2], Vec<u8>), Error> {
    use zeroize::Zeroize;
    if s.len() > MAX_BASE58_LEN {
        return Err(Error::Parse);
    }
    let mut buf = [0u8; MAX_BASE58_LEN];
    let len = decode_base58(s, &mut buf)?;
    let result = (|| {
        let raw = &buf[..len];
        if raw.len() < 6 {
            return Err(Error::Parse);
        }
        let (body, cksum) = raw.split_at(raw.len() - 4);
        let expect = blake256::sum256d(body);
        if expect[..4] != *cksum {
            return Err(Error::BadChecksum);
        }
        let prefix = [body[0], body[1]];
        Ok((prefix, body[2..].to_vec()))
    })();
    buf.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // dcrd reference vector: payScript 76a914<hash160>88ac for
    // DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu (mainnet P2PKH prefix 0x073f).
    const HASH160: [u8; 20] = [
        0x27, 0x89, 0xd5, 0x8c, 0xfa, 0x09, 0x57, 0xd2, 0x06, 0xf0, 0x25, 0xc2, 0xaf, 0x05, 0x6f,
        0xc8, 0xa7, 0x7c, 0xeb, 0xb0,
    ];

    #[test]
    fn p2pkh_address_roundtrip() {
        let addr = check_encode(&HASH160, [0x07, 0x3f]);
        assert_eq!(addr, "DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu");
        let (prefix, payload) = check_decode(&addr).unwrap();
        assert_eq!(prefix, [0x07, 0x3f]);
        assert_eq!(payload, HASH160);
    }

    /// A string that stops being base58 part-way must leave nothing in the
    /// caller's buffer: by the bad character it holds the value of everything
    /// before it. Freed heap is covered by `tests/base58_wipe.rs`; this is the
    /// buffer itself, which only the helper's own caller can look at.
    #[test]
    fn failed_decode_wipes_the_buffer() {
        let mut buf = [0u8; MAX_BASE58_LEN];
        // The reference address with its last character replaced by `l`,
        // which is not in the alphabet.
        assert_eq!(
            decode_base58("DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJl", &mut buf),
            Err(Error::Base58)
        );
        assert_eq!(buf, [0u8; MAX_BASE58_LEN]);

        // The intact string decodes into the same buffer: prefix, hash160 and
        // checksum, 26 bytes.
        let len = decode_base58("DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu", &mut buf).unwrap();
        assert_eq!(len, 26);
        assert_eq!(&buf[..2], &[0x07, 0x3f]);
        assert_eq!(&buf[2..22], &HASH160);
    }

    #[test]
    fn bad_checksum_rejected() {
        assert_eq!(
            check_decode("DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJv"),
            Err(Error::BadChecksum)
        );
    }

    #[test]
    fn decode_base58_enforces_max_len_directly() {
        let mut buf = [0xa5u8; MAX_BASE58_LEN];
        let oversized = "1".repeat(MAX_BASE58_LEN + 1);
        assert_eq!(decode_base58(&oversized, &mut buf), Err(Error::Parse));
        assert_eq!(buf, [0u8; MAX_BASE58_LEN]);
    }

    #[test]
    fn check_encode_stack_and_heap_paths_roundtrip() {
        for len in [0usize, 1, 20, 33, 57, 58, 59, 76] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 13 + 7) as u8).collect();
            let encoded = check_encode(&payload, [0x07, 0x3f]);
            let (prefix, decoded) = check_decode(&encoded).unwrap();
            assert_eq!(prefix, [0x07, 0x3f], "len={len}");
            assert_eq!(decoded, payload, "len={len}");
        }
    }
}
