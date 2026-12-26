// SPDX-License-Identifier: ISC
//! Decred message signing and verification (`dcrwallet`/`dcrd` compatible).
//!
//! Decred signs messages by hashing:
//!
//! ```text
//! varint(len("Decred Signed Message:\n")) ‖ "Decred Signed Message:\n" ‖ varint(len(message)) ‖ message
//! ```
//!
//! with a **single** BLAKE-256 (unlike Bitcoin's double SHA-256), then producing
//! a 65-byte compact recoverable secp256k1 ECDSA signature:
//!
//! ```text
//! [header (1 byte)] ‖ [r (32 bytes)] ‖ [s (32 bytes)]
//! ```
//!
//! where `header = 27 + recovery_id + 4` (`31..=34`) indicates a compressed
//! secp256k1 public key.

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{All, Message, PublicKey, Secp256k1, SecretKey};

use crate::address::{Address, AddressKind};
use crate::blake256::Blake256;
use crate::hashing::hash160;
use crate::tx::update_varint;
use crate::Error;

/// Domain-separation prefix used by `dcrd` / `dcrwallet` message signing.
pub const MESSAGE_SIGN_HEADER: &[u8] = b"Decred Signed Message:\n";

/// Byte length of a Decred compact recoverable ECDSA signature.
pub const COMPACT_SIGNATURE_LEN: usize = 65;

/// Header offset for compact recoverable signatures (`dcrd` `compactSigMagicOffset`).
const COMPACT_SIG_MAGIC_OFFSET: u8 = 27;

/// Compressed public key flag added to [`COMPACT_SIG_MAGIC_OFFSET`].
const COMPACT_SIG_COMP_PUB_KEY: u8 = 4;

/// Compute the Decred message-signing digest: single BLAKE-256 over the
/// length-prefixed header and length-prefixed message bytes.
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    let mut h = Blake256::new();
    update_varint(&mut h, MESSAGE_SIGN_HEADER.len() as u64);
    h.update(MESSAGE_SIGN_HEADER);
    update_varint(&mut h, message.len() as u64);
    h.update(message);
    h.finalize()
}

/// Sign `message` with `secret`, returning the 65-byte `dcrd`-compatible
/// compact recoverable ECDSA signature for a compressed secp256k1 pubkey.
pub fn sign_message(
    secp: &Secp256k1<All>,
    secret: &SecretKey,
    message: &[u8],
) -> [u8; COMPACT_SIGNATURE_LEN] {
    let digest = message_hash(message);
    let msg = Message::from_digest(digest);
    let sig = secp.sign_ecdsa_recoverable(&msg, secret);
    let (recid, compact) = sig.serialize_compact();
    let mut out = [0u8; COMPACT_SIGNATURE_LEN];
    out[0] = COMPACT_SIG_MAGIC_OFFSET + (recid.to_i32() as u8) + COMPACT_SIG_COMP_PUB_KEY;
    out[1..].copy_from_slice(&compact);
    out
}

/// Recover the compressed secp256k1 public key from a 65-byte Decred compact
/// message signature.
pub fn recover_message_pubkey(
    secp: &Secp256k1<All>,
    message: &[u8],
    signature: &[u8; COMPACT_SIGNATURE_LEN],
) -> Result<PublicKey, Error> {
    let min_header = COMPACT_SIG_MAGIC_OFFSET + COMPACT_SIG_COMP_PUB_KEY;
    let max_header = min_header + 3;
    if signature[0] < min_header || signature[0] > max_header {
        return Err(Error::Parse);
    }
    let recid =
        RecoveryId::from_i32(i32::from(signature[0] - min_header)).map_err(|_| Error::Parse)?;
    let sig = RecoverableSignature::from_compact(&signature[1..], recid)
        .map_err(|_| Error::Parse)?;
    let msg = Message::from_digest(message_hash(message));
    secp.recover_ecdsa(&msg, &sig).map_err(|_| Error::Parse)
}

/// Verify a 65-byte Decred compact message signature against a P2PKH `address`.
pub fn verify_message(
    secp: &Secp256k1<All>,
    address: &Address,
    message: &[u8],
    signature: &[u8; COMPACT_SIGNATURE_LEN],
) -> Result<bool, Error> {
    if address.kind != AddressKind::P2pkh {
        return Ok(false);
    }
    let pk = recover_message_pubkey(secp, message, signature)?;
    Ok(hash160(&pk.serialize()) == address.hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::{ExtPrivKey, BRANCH_EXTERNAL};
    use crate::network::Network;

    #[test]
    fn sign_and_verify_roundtrip_mainnet_and_testnet() {
        let secp = Secp256k1::new();
        let seed = [0x5Au8; 32];
        for net in [Network::Mainnet, Network::Testnet, Network::Simnet] {
            let master = ExtPrivKey::master_from_seed(&seed, net).unwrap();
            let acct = master.account_key(&secp, 0).unwrap();
            let key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
            let addr = Address::from_pubkey(&key.compressed_pubkey(&secp), net);

            let sig = sign_message(&secp, &key.secret, b"Hello Decred Koban");
            assert!((31..=34).contains(&sig[0]));
            assert!(verify_message(&secp, &addr, b"Hello Decred Koban", &sig).unwrap());
            assert!(!verify_message(&secp, &addr, b"Hello Decred Koban!", &sig).unwrap());

            let other = acct.address_key(&secp, BRANCH_EXTERNAL, 1).unwrap();
            let other_addr = Address::from_pubkey(&other.compressed_pubkey(&secp), net);
            assert!(!verify_message(&secp, &other_addr, b"Hello Decred Koban", &sig).unwrap());
        }
    }

    #[test]
    fn sign_empty_and_long_messages() {
        let secp = Secp256k1::new();
        let seed = [0x42u8; 32];
        let master = ExtPrivKey::master_from_seed(&seed, Network::Mainnet).unwrap();
        let key = master
            .account_key(&secp, 0)
            .unwrap()
            .address_key(&secp, BRANCH_EXTERNAL, 0)
            .unwrap();
        let addr = Address::from_pubkey(&key.compressed_pubkey(&secp), Network::Mainnet);

        for msg in [b"".as_slice(), &[b'A'; 300]] {
            let sig = sign_message(&secp, &key.secret, msg);
            assert!(verify_message(&secp, &addr, msg, &sig).unwrap());
        }
    }

    #[test]
    fn rejects_non_compressed_header_byte() {
        let secp = Secp256k1::new();
        let seed = [0x42u8; 32];
        let master = ExtPrivKey::master_from_seed(&seed, Network::Mainnet).unwrap();
        let key = master
            .account_key(&secp, 0)
            .unwrap()
            .address_key(&secp, BRANCH_EXTERNAL, 0)
            .unwrap();
        let mut sig = sign_message(&secp, &key.secret, b"test");
        sig[0] = 27;
        assert_eq!(
            recover_message_pubkey(&secp, b"test", &sig),
            Err(Error::Parse)
        );
    }
}
