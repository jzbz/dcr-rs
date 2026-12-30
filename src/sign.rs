// SPDX-License-Identifier: ISC
//! ECDSA signing for Decred P2PKH inputs.
//!
//! Standard Decred spends use DER-encoded ECDSA secp256k1 signatures with the
//! sighash-type byte appended, pushed alongside the compressed pubkey:
//! `sigScript = PUSH(der_sig ‖ hashType) PUSH(compressed_pubkey)`.
//!
//! Signatures are RFC6979-deterministic and low-S normalized (consensus
//! requires canonical S; the `secp256k1` crate normalizes on signing).

use alloc::vec::Vec;

use secp256k1::{ecdsa::Signature, All, Message, PublicKey, Secp256k1, SecretKey};

use crate::address::{p2pkh_script, parse_stake_script, stake_p2pkh_script, AddressKind};
use crate::hashing::hash160;
use crate::sighash::{prefix_hash_all, signature_hash_all_cached, SIGHASH_ALL};
use crate::tx::MsgTx;
use crate::Error;

/// Sign input `idx` (P2PKH) and return the complete signature script.
///
/// The public key published in the script is derived from `secret` here rather
/// than supplied by the caller, so the two cannot disagree. `prevout_script` must
/// be the P2PKH script of that key, and is checked: together those make it
/// impossible to produce a well-formed-looking sigScript that does not actually
/// satisfy the script being spent.
///
/// That combination matters because the failure is otherwise invisible. A
/// signature made by key A published alongside key B's pubkey is canonical DER,
/// low-S, and exactly the usual 107 bytes; nothing about it looks wrong until
/// every node rejects the transaction with "false stack entry at end of script
/// execution", or the companion silently drops it and the payment simply never
/// confirms.
///
/// When signing more than one input, use [`sign_p2pkh_input_cached`] so the
/// input-independent half of the sighash is computed once.
pub fn sign_p2pkh_input(
    secp: &Secp256k1<All>,
    tx: &MsgTx,
    idx: usize,
    prevout_script: &[u8],
    secret: &SecretKey,
) -> Result<Vec<u8>, Error> {
    sign_p2pkh_input_cached(secp, tx, idx, prevout_script, secret, &prefix_hash_all(tx))
}

/// [`sign_p2pkh_input`] with the input-independent prefix hash supplied by the
/// caller (see [`prefix_hash_all`]). Signing every input of an N-input
/// transaction this way hashes the prefix once rather than N times; the
/// per-input witness hash still grows with N.
pub fn sign_p2pkh_input_cached(
    secp: &Secp256k1<All>,
    tx: &MsgTx,
    idx: usize,
    prevout_script: &[u8],
    secret: &SecretKey,
    prefix_hash: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    // Derive the pubkey from the signing key, then bind it to the script being
    // spent. One point multiplication and one hash160 — the same multiplication
    // the caller would otherwise have done to build the script.
    let compressed_pubkey = PublicKey::from_secret_key(secp, secret).serialize();
    if prevout_script != p2pkh_script(&hash160(&compressed_pubkey)) {
        return Err(Error::ScriptMismatch);
    }

    let sighash = signature_hash_all_cached(tx, idx, prevout_script, prefix_hash)?;
    let msg = Message::from_digest(sighash);
    let mut sig: Signature = secp.sign_ecdsa(&msg, secret);
    // Defense in depth — normalize even though sign_ecdsa already produces low-S.
    sig.normalize_s();

    Ok(build_sig_script(&sig, &compressed_pubkey))
}

/// Sign input `idx` spending a mature stake-tagged P2PKH output
/// (`OP_SSTXCHANGE`, `OP_SSGEN`, or `OP_SSRTX` + P2PKH) and return the complete
/// signature script.
///
/// Refuses plain untagged scripts and `OP_SSTX` voting outputs (which only a
/// vote or revocation may spend).
pub fn sign_stake_p2pkh_input_cached(
    secp: &Secp256k1<All>,
    tx: &MsgTx,
    idx: usize,
    prevout_script: &[u8],
    secret: &SecretKey,
    prefix_hash: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let (tag, kind, _) = parse_stake_script(prevout_script).ok_or(Error::ScriptMismatch)?;
    if kind != AddressKind::P2pkh || !tag.is_spendable_as_coin() {
        return Err(Error::ScriptMismatch);
    }
    let compressed_pubkey = PublicKey::from_secret_key(secp, secret).serialize();
    if prevout_script != stake_p2pkh_script(tag, &hash160(&compressed_pubkey)) {
        return Err(Error::ScriptMismatch);
    }

    let sighash = signature_hash_all_cached(tx, idx, prevout_script, prefix_hash)?;
    let msg = Message::from_digest(sighash);
    let mut sig: Signature = secp.sign_ecdsa(&msg, secret);
    sig.normalize_s();

    Ok(build_sig_script(&sig, &compressed_pubkey))
}

/// Stack-allocated P2PKH signature script (`PUSH(der || hashType) PUSH(pubkey)`).
/// Maximum DER signature is 72 B -> `1 + 72 + 1 + 1 + 33 = 108` B.
#[cfg(feature = "airgap")]
pub(crate) const MAX_P2PKH_SIG_SCRIPT_LEN: usize = 108;

#[cfg(feature = "airgap")]
pub(crate) struct SigScriptBuf {
    buf: [u8; MAX_P2PKH_SIG_SCRIPT_LEN],
    len: usize,
}

#[cfg(feature = "airgap")]
impl SigScriptBuf {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Derive the compressed pubkey for `secret` and verify that it matches
/// `prevout_script` on `tree` (`0` = plain P2PKH, `1` = mature stake-tagged
/// P2PKH). Returns the 33-byte compressed pubkey on success.
#[cfg(feature = "airgap")]
pub(crate) fn verify_secret_matches_script(
    secp: &Secp256k1<All>,
    secret: &SecretKey,
    tree: u8,
    prevout_script: &[u8],
) -> Result<[u8; 33], Error> {
    match tree {
        0 => {
            let compressed_pubkey = PublicKey::from_secret_key(secp, secret).serialize();
            if prevout_script != p2pkh_script(&hash160(&compressed_pubkey)) {
                return Err(Error::ScriptMismatch);
            }
            Ok(compressed_pubkey)
        }
        1 => {
            let (tag, kind, _) = parse_stake_script(prevout_script).ok_or(Error::ScriptMismatch)?;
            if kind != AddressKind::P2pkh || !tag.is_spendable_as_coin() {
                return Err(Error::ScriptMismatch);
            }
            let compressed_pubkey = PublicKey::from_secret_key(secp, secret).serialize();
            if prevout_script != stake_p2pkh_script(tag, &hash160(&compressed_pubkey)) {
                return Err(Error::ScriptMismatch);
            }
            Ok(compressed_pubkey)
        }
        _ => Err(Error::InvalidRequest("unsupported transaction tree")),
    }
}

/// Sign a precomputed sighash with `secret` and encode `PUSH(der || hashType)
/// PUSH(compressed_pubkey)` on the stack without heap allocation.
#[cfg(feature = "airgap")]
pub(crate) fn sign_sighash_to_buf(
    secp: &Secp256k1<All>,
    sighash: [u8; 32],
    secret: &SecretKey,
    compressed_pubkey: &[u8; 33],
) -> SigScriptBuf {
    let msg = Message::from_digest(sighash);
    let mut sig: Signature = secp.sign_ecdsa(&msg, secret);
    // Defense in depth — normalize even though sign_ecdsa already produces low-S.
    sig.normalize_s();
    let (buf, len) = encode_sig_script_array(&sig, compressed_pubkey);
    SigScriptBuf { buf, len }
}

/// `PUSH(der ‖ hashType) PUSH(pubkey)` with canonical single-byte pushes (a DER
/// signature is at most 72 bytes and a compressed pubkey is 33, so both operands
/// are < 76 and the length byte *is* the push opcode).
fn encode_sig_script_array(sig: &Signature, pubkey: &[u8; 33]) -> ([u8; 108], usize) {
    let der = sig.serialize_der();
    let der_len = der.len();
    debug_assert!(der_len + 1 < 76);
    let mut buf = [0u8; 108];
    buf[0] = (der_len + 1) as u8;
    buf[1..1 + der_len].copy_from_slice(&der);
    buf[1 + der_len] = SIGHASH_ALL as u8;
    buf[2 + der_len] = pubkey.len() as u8;
    buf[3 + der_len..3 + der_len + 33].copy_from_slice(pubkey);
    (buf, 3 + der_len + 33)
}

fn build_sig_script(sig: &Signature, pubkey: &[u8; 33]) -> Vec<u8> {
    let (buf, len) = encode_sig_script_array(sig, pubkey);
    buf[..len].to_vec()
}
