// SPDX-License-Identifier: ISC
//! Decred hashing helpers built on BLAKE-256.
//!
//! * `hash160` = `ripemd160(blake256(x))` — the pubkey/script hash used in
//!   addresses (dcrd `txscript/stdaddr.Hash160`).
//! * base58check uses a **double-BLAKE256** checksum (`blake256(blake256)[..4]`),
//!   NOT Bitcoin's double-SHA256 (`github.com/decred/base58`).

use alloc::string::String;
use alloc::vec::Vec;

use ripemd::{Digest, Ripemd160};

use crate::blake256;
use crate::Error;

/// `ripemd160(blake256(buf))` → 20 bytes.
pub fn hash160(buf: &[u8]) -> [u8; 20] {
    let b = blake256::sum256(buf);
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
    let mut buf = Vec::with_capacity(2 + payload.len() + 4);
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(payload);
    let cksum = blake256::sum256d(&buf);
    buf.extend_from_slice(&cksum[..4]);
    bs58::encode(buf).into_string()
}

/// Longest base58 string this crate will decode.
///
/// Base58 decoding is quadratic in the input length, so an unbounded string is a
/// cheap way to stall a signer that decodes whatever a QR code contained — a
/// 128 KB string already costs seconds. Everything here is far shorter: an
/// address is ~35 characters and the longest, an 82-byte extended key, is 112.
pub const MAX_BASE58_LEN: usize = 128;

/// Decode and verify a base58check string, returning `(2-byte prefix, payload)`.
///
/// Rejects anything longer than [`MAX_BASE58_LEN`] before decoding.
///
/// The decode buffer is wiped on every exit. This decodes whatever it is handed,
/// and a `dprv…` pasted where an address belongs is valid base58check: all 82
/// bytes, raw secret included, decode and pass the checksum before any caller
/// gets to look at the prefix. The returned payload is the caller's to wipe if it
/// turns out not to be what was expected.
pub fn check_decode(s: &str) -> Result<([u8; 2], Vec<u8>), Error> {
    use zeroize::Zeroize;
    if s.len() > MAX_BASE58_LEN {
        return Err(Error::Parse);
    }
    let mut raw = bs58::decode(s).into_vec().map_err(|_| Error::Base58)?;
    let result = (|| {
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
    raw.zeroize();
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

    #[test]
    fn bad_checksum_rejected() {
        assert_eq!(
            check_decode("DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJv"),
            Err(Error::BadChecksum)
        );
    }
}
