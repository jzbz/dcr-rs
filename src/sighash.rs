// SPDX-License-Identifier: ISC
//! Decred signature hash — `txscript/sighash.go` `calcSignatureHash`.
//!
//! This is **not** Bitcoin's BIP143. The message signed for input `idx` is:
//!
//! ```text
//! prefixHash  = blake256( version|(1<<16) ‖ inputs(outpoint+seq) ‖ outputs ‖ locktime ‖ expiry )
//! witnessHash = blake256( version|(3<<16) ‖ count ‖ per-input: signScript for idx else empty )
//! sighash     = blake256( LE32(hashType) ‖ prefixHash ‖ witnessHash )
//! ```
//!
//! `signScript` is the prevout pkScript being spent (for P2PKH inputs, the
//! 25-byte DUP HASH160 … CHECKSIG script). Only SigHashAll is implemented —
//! a send/receive wallet never needs the other modes.

use crate::blake256::{self, PublicBlake256};
use crate::tx::{put_varint_slice, update_varint_public, varint_size, MsgTx};
use crate::Error;

/// The SigHashAll hash-type word.
pub const SIGHASH_ALL: u32 = 0x1;

const SIGHASH_SERIALIZE_WITNESS: u32 = 3;

/// Stack buffer fast-path ceiling for the witness commitment preimage.
/// Covers up to ~224 inputs with 25-byte P2PKH scripts in one shot while keeping
/// stack frames small for bare-metal `no_std` targets.
const WITNESS_STACK_CAP: usize = 256;

#[inline]
fn finalize_sighash(prefix_hash: &[u8; 32], witness_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 4 + 64];
    buf[..4].copy_from_slice(&SIGHASH_ALL.to_le_bytes());
    buf[4..36].copy_from_slice(prefix_hash);
    buf[36..].copy_from_slice(witness_hash);
    blake256::sum256_68(&buf)
}

/// The prefix half of the SigHashAll signature hash.
///
/// Under SigHashAll every input and output is committed verbatim, so the bytes
/// hashed here are exactly the prefix serialization — the same bytes
/// [`MsgTx::tx_hash`] hashes. Two consequences, both of which dcrd relies on:
///
///  * the prefix hash **is** the transaction's txid; and
///  * it does not depend on which input is being signed, nor on any signature
///    script (those live in the witness), so it is invariant while a tx is
///    being signed input by input.
///
/// Compute it once and pass it to [`signature_hash_all_cached`], as dcrd's
/// `cachedPrefix` does, so signing each input stops re-serializing and
/// re-hashing the whole prefix. The witness half still covers every input, so
/// signing all N inputs remains O(N²), with a far smaller constant.
pub fn prefix_hash_all(tx: &MsgTx) -> [u8; 32] {
    tx.tx_hash()
}

/// Compute the SigHashAll signature hash for input `idx`, spending a prevout
/// whose pkScript is `sign_script`.
///
/// This recomputes the prefix hash on every call. When signing more than one
/// input, hoist it out with [`prefix_hash_all`] and use
/// [`signature_hash_all_cached`]; the result is identical.
pub fn signature_hash_all(tx: &MsgTx, idx: usize, sign_script: &[u8]) -> Result<[u8; 32], Error> {
    signature_hash_all_cached(tx, idx, sign_script, &prefix_hash_all(tx))
}

/// [`signature_hash_all`] with the input-independent prefix hash supplied by the
/// caller.
///
/// `prefix_hash` must come from [`prefix_hash_all`] for **this** transaction; it
/// is the one part of the sighash that is shared across inputs. Passing a hash
/// from a different transaction produces a signature over that other
/// transaction's inputs and outputs, so treat it as part of the message.
pub fn signature_hash_all_cached(
    tx: &MsgTx,
    idx: usize,
    sign_script: &[u8],
    prefix_hash: &[u8; 32],
) -> Result<[u8; 32], Error> {
    signature_hash_all_for_count(tx.version, tx.tx_in.len(), idx, sign_script, prefix_hash)
}

pub(crate) fn signature_hash_all_for_count(
    tx_version: u16,
    n_in: usize,
    idx: usize,
    sign_script: &[u8],
    prefix_hash: &[u8; 32],
) -> Result<[u8; 32], Error> {
    if idx >= n_in {
        return Err(Error::SigHashIndex);
    }

    // ---- witness hash (commits sign_script for idx, empty for the rest) ----
    let wver = (tx_version as u32) | (SIGHASH_SERIALIZE_WITNESS << 16);
    let witness_size = 4usize
        .saturating_add(varint_size(n_in as u64))
        .saturating_add(n_in - 1)
        .saturating_add(varint_size(sign_script.len() as u64))
        .saturating_add(sign_script.len());
    let witness_hash = if witness_size <= WITNESS_STACK_CAP {
        let mut wbuf = [0u8; WITNESS_STACK_CAP];
        wbuf[0..4].copy_from_slice(&wver.to_le_bytes());
        let mut off = 4 + put_varint_slice(&mut wbuf[4..], n_in as u64);
        // `idx` zero bytes for non-signed inputs before `idx` are already 0.
        off += idx;
        off += put_varint_slice(&mut wbuf[off..], sign_script.len() as u64);
        wbuf[off..off + sign_script.len()].copy_from_slice(sign_script);
        blake256::sum256_public(&wbuf[..witness_size])
    } else {
        let mut h = PublicBlake256::new();
        h.update(&wver.to_le_bytes());
        update_varint_public(&mut h, n_in as u64);
        h.update_zeros(idx);
        update_varint_public(&mut h, sign_script.len() as u64);
        h.update(sign_script);
        h.update_zeros(n_in - 1 - idx);
        h.finalize()
    };

    Ok(finalize_sighash(prefix_hash, &witness_hash))
}

/// Sequential batch-signing cursor for `SigHashAll` witness hashing across
/// inputs `0..n_in`.
///
/// Below `WITNESS_STACK_CAP` (<= 225 P2PKH/stake-P2PKH inputs), delegates to
/// the one-shot stack buffer fast path. Above it, keeps a running
/// `PublicBlake256` state over `wver || varint(n_in) || [0x00; idx]` so each
/// input clones the already-compressed zero prefix and advances it by one zero
/// byte instead of re-hashing the leading zeros from byte 0 — roughly halving
/// witness BLAKE-256 block compressions on large consolidations.
#[cfg(any(feature = "airgap", test))]
pub(crate) struct WitnessSighashCursor {
    tx_version: u16,
    n_in: usize,
    next_idx: usize,
    prefix_state: Option<PublicBlake256>,
}

#[cfg(any(feature = "airgap", test))]
impl WitnessSighashCursor {
    pub(crate) fn new(tx_version: u16, n_in: usize) -> Self {
        // Max P2PKH / stake-P2PKH script length is 26 bytes. Only allocate the
        // streaming prefix state when witness bytes can exceed WITNESS_STACK_CAP.
        let max_p2pkh_witness = 4usize
            .saturating_add(varint_size(n_in as u64))
            .saturating_add(n_in.saturating_sub(1))
            .saturating_add(1 + 26);
        let prefix_state = if n_in > 0 && max_p2pkh_witness > WITNESS_STACK_CAP {
            let wver = (tx_version as u32) | (SIGHASH_SERIALIZE_WITNESS << 16);
            let mut h = PublicBlake256::new();
            h.update(&wver.to_le_bytes());
            update_varint_public(&mut h, n_in as u64);
            Some(h)
        } else {
            None
        };
        WitnessSighashCursor {
            tx_version,
            n_in,
            next_idx: 0,
            prefix_state,
        }
    }

    pub(crate) fn sighash_next(
        &mut self,
        idx: usize,
        sign_script: &[u8],
        prefix_hash: &[u8; 32],
    ) -> Result<[u8; 32], Error> {
        if idx != self.next_idx || idx >= self.n_in {
            return Err(Error::SigHashIndex);
        }
        self.next_idx += 1;
        if let Some(ref mut st) = self.prefix_state {
            let mut h = st.clone();
            update_varint_public(&mut h, sign_script.len() as u64);
            h.update(sign_script);
            h.update_zeros(self.n_in - 1 - idx);
            let witness_hash = h.finalize();
            st.update_zeros(1);
            Ok(finalize_sighash(prefix_hash, &witness_hash))
        } else {
            signature_hash_all_for_count(self.tx_version, self.n_in, idx, sign_script, prefix_hash)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_cursor_matches_single_input_sighash_across_stack_cap() {
        let prefix_hash = [0x42u8; 32];
        let p2pkh = [0x76u8; 25];
        let stake_p2pkh = [0xbdu8; 26];

        for n_in in [1usize, 10, 224, 225, 226, 300] {
            let mut cursor = WitnessSighashCursor::new(1, n_in);
            for idx in 0..n_in {
                let script: &[u8] = if idx % 3 == 0 { &stake_p2pkh } else { &p2pkh };
                let got = cursor.sighash_next(idx, script, &prefix_hash).unwrap();
                let want =
                    signature_hash_all_for_count(1, n_in, idx, script, &prefix_hash).unwrap();
                assert_eq!(got, want, "n_in={n_in}, idx={idx}");
            }
            assert_eq!(
                cursor.sighash_next(n_in, &p2pkh, &prefix_hash),
                Err(Error::SigHashIndex)
            );
        }

        // Out-of-order index must be rejected.
        let mut cursor = WitnessSighashCursor::new(1, 3);
        assert_eq!(
            cursor.sighash_next(1, &p2pkh, &prefix_hash),
            Err(Error::SigHashIndex)
        );
    }
}
