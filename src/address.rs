// SPDX-License-Identifier: ISC
//! Decred v0 addresses: P2PKH (ecdsa-secp256k1) and P2SH.
//!
//! dcrd `chaincfg` address IDs (see [`Network`]) with the double-BLAKE256
//! base58check from [`crate::hashing`]. Payment scripts per
//! `txscript/stdaddr`:
//!
//! * P2PKH: `DUP HASH160 <20> EQUALVERIFY CHECKSIG` (25 bytes)
//! * P2SH:  `HASH160 <20> EQUAL` (23 bytes)

use alloc::string::String;
use alloc::vec::Vec;

use crate::hashing::{check_decode, check_encode_20, hash160};
use crate::network::Network;
use crate::Error;

const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_DATA_20: u8 = 0x14;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_EQUAL: u8 = 0x87;
const OP_CHECKSIG: u8 = 0xac;

/// Standard `OP_RETURN` null-data opcode (`0x6a`).
pub const OP_RETURN: u8 = 0x6a;
/// Stake opcode tagging a ticket purchase voting-rights output (`0xba`).
pub const OP_SSTX: u8 = 0xba;
/// Stake opcode tagging a vote payout output (`0xbb`).
pub const OP_SSGEN: u8 = 0xbb;
/// Stake opcode tagging a revocation payout output (`0xbc`).
pub const OP_SSRTX: u8 = 0xbc;
/// Stake opcode tagging a ticket purchase change output (`0xbd`).
pub const OP_SSTXCHANGE: u8 = 0xbd;

const OP_DATA_30: u8 = 0x1e;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const COMMIT_P2SH_FLAG: u64 = 1 << 63;

/// Decred stake opcode prefix on a stake-tagged P2PKH or P2SH output script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StakeTag {
    /// Ticket purchase voting rights (`OP_SSTX`, `0xba`).
    Sstx,
    /// Vote payout (`OP_SSGEN`, `0xbb`).
    Ssgen,
    /// Revocation payout (`OP_SSRTX`, `0xbc`).
    Ssrtx,
    /// Ticket purchase change (`OP_SSTXCHANGE`, `0xbd`).
    SstxChange,
}

impl StakeTag {
    /// Consensus opcode byte for this stake tag.
    pub const fn opcode(self) -> u8 {
        match self {
            StakeTag::Sstx => OP_SSTX,
            StakeTag::Ssgen => OP_SSGEN,
            StakeTag::Ssrtx => OP_SSRTX,
            StakeTag::SstxChange => OP_SSTXCHANGE,
        }
    }

    /// Decode a consensus stake opcode byte.
    pub const fn from_opcode(op: u8) -> Option<Self> {
        match op {
            OP_SSTX => Some(StakeTag::Sstx),
            OP_SSGEN => Some(StakeTag::Ssgen),
            OP_SSRTX => Some(StakeTag::Ssrtx),
            OP_SSTXCHANGE => Some(StakeTag::SstxChange),
            _ => None,
        }
    }

    /// Whether a stake-tagged P2PKH output with this tag can be spent like a
    /// regular coin once mature (everything except `OP_SSTX`, which only a vote
    /// or revocation may spend).
    pub const fn is_spendable_as_coin(self) -> bool {
        matches!(
            self,
            StakeTag::Ssgen | StakeTag::Ssrtx | StakeTag::SstxChange
        )
    }
}

/// Parsed fields from an `SStx` ticket reward commitment (`OP_RETURN` 30+ byte
/// push).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SstxCommitment {
    /// Whether the reward address is P2PKH or P2SH.
    pub kind: AddressKind,
    /// 20-byte `hash160` of the reward pubkey or redeem script.
    pub hash: [u8; 20],
    /// Committed contribution amount in atoms (P2SH flag bit cleared).
    pub amount: i64,
    /// Encoded vote/revocation fee limit exponents (low byte = vote, high byte
    /// = revocation).
    pub fee_limits: u16,
}

impl SstxCommitment {
    /// The reward address encoded for `network`.
    pub fn address(&self, network: Network) -> Address {
        Address {
            network,
            kind: self.kind,
            hash: self.hash,
        }
    }
}

/// The script template an address pays to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// Pay-to-pubkey-hash (ecdsa-secp256k1), `Ds…` on mainnet.
    P2pkh,
    /// Pay-to-script-hash, `Dc…` on mainnet.
    P2sh,
}

/// A parsed Decred address: network + kind + 20-byte hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    /// Which network's version bytes the address carries.
    pub network: Network,
    /// P2PKH or P2SH.
    pub kind: AddressKind,
    /// `hash160` of the pubkey (P2PKH) or redeem script (P2SH).
    pub hash: [u8; 20],
}

impl Address {
    /// P2PKH address for a 20-byte pubkey hash.
    pub fn p2pkh(hash: [u8; 20], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2pkh,
            hash,
        }
    }

    /// P2SH address for a 20-byte script hash.
    pub fn p2sh(hash: [u8; 20], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2sh,
            hash,
        }
    }

    /// P2PKH address for a compressed public key.
    ///
    /// Takes a fixed 33-byte array rather than a slice on purpose: Decred
    /// commits to the *compressed* pubkey, so hashing an uncompressed (65-byte)
    /// or truncated key would mint a well-formed address that nothing can ever
    /// spend, with no error to notice.
    pub fn from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        Address::p2pkh(hash160(pubkey), network)
    }

    /// Classify a pkScript as one of the standard address templates.
    pub fn from_script(script: &[u8], network: Network) -> Option<Self> {
        if let Some(h) = p2pkh_hash160(script) {
            return Some(Address::p2pkh(h, network));
        }
        p2sh_hash160(script).map(|h| Address::p2sh(h, network))
    }

    /// Decode a base58check address string, detecting network and kind from
    /// the 2-byte version prefix.
    pub fn decode(s: &str) -> Result<Self, Error> {
        use zeroize::Zeroize;
        let (prefix, mut payload) = check_decode(s)?;
        // Identify the prefix first so e.g. a P2PK address (33-byte payload)
        // reports UnknownPrefix, not a length error.
        let result = (|| {
            let kind = if let Some(network) = Network::from_p2pkh_id(prefix) {
                (network, AddressKind::P2pkh)
            } else if let Some(network) = Network::from_p2sh_id(prefix) {
                (network, AddressKind::P2sh)
            } else {
                return Err(Error::UnknownPrefix);
            };
            let hash: [u8; 20] = payload.as_slice().try_into().map_err(|_| Error::Parse)?;
            Ok(Address {
                network: kind.0,
                kind: kind.1,
                hash,
            })
        })();
        // An address payload is public, but a pasted `dprv…` also decodes this
        // far (see `check_decode`) and is refused only above, with its raw
        // secret in `payload`. Wipe on every exit rather than reason about which.
        payload.zeroize();
        result
    }

    /// [`Self::decode`], additionally requiring the address to belong to
    /// `network`.
    ///
    /// Prefer this wherever a network is already known. [`Self::decode`] reports
    /// whichever network the prefix names, and [`Self::pk_script`] is
    /// network-blind — it pays the 20-byte hash regardless — so decoding a
    /// pasted testnet address on mainnet and paying it produces a perfectly
    /// valid mainnet payment to an address the user never meant to use.
    pub fn decode_for(s: &str, network: Network) -> Result<Self, Error> {
        let addr = Address::decode(s)?;
        if addr.network != network {
            return Err(Error::UnknownPrefix);
        }
        Ok(addr)
    }

    /// The base58check address string.
    pub fn encode(&self) -> String {
        let prefix = match self.kind {
            AddressKind::P2pkh => self.network.p2pkh_addr_id(),
            AddressKind::P2sh => self.network.p2sh_addr_id(),
        };
        check_encode_20(&self.hash, prefix)
    }

    /// The pkScript paying this address.
    pub fn pk_script(&self) -> Vec<u8> {
        match self.kind {
            AddressKind::P2pkh => p2pkh_script(&self.hash).to_vec(),
            AddressKind::P2sh => p2sh_script(&self.hash).to_vec(),
        }
    }
}

impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Build the 25-byte v0 P2PKH script for a 20-byte pubkey hash.
pub fn p2pkh_script(hash160: &[u8; 20]) -> [u8; 25] {
    let mut s = [0u8; 25];
    s[0] = OP_DUP;
    s[1] = OP_HASH160;
    s[2] = OP_DATA_20;
    s[3..23].copy_from_slice(hash160);
    s[23] = OP_EQUALVERIFY;
    s[24] = OP_CHECKSIG;
    s
}

/// Build the 23-byte v0 P2SH script for a 20-byte script hash.
pub fn p2sh_script(hash160: &[u8; 20]) -> [u8; 23] {
    let mut s = [0u8; 23];
    s[0] = OP_HASH160;
    s[1] = OP_DATA_20;
    s[2..22].copy_from_slice(hash160);
    s[22] = OP_EQUAL;
    s
}

/// Extract the 20-byte hash160 from a standard P2PKH script, if it is one.
pub fn p2pkh_hash160(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() == 25
        && script[0] == OP_DUP
        && script[1] == OP_HASH160
        && script[2] == OP_DATA_20
        && script[23] == OP_EQUALVERIFY
        && script[24] == OP_CHECKSIG
    {
        let mut h = [0u8; 20];
        h.copy_from_slice(&script[3..23]);
        Some(h)
    } else {
        None
    }
}

/// Extract the 20-byte hash160 from a standard P2SH script, if it is one.
pub fn p2sh_hash160(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() == 23
        && script[0] == OP_HASH160
        && script[1] == OP_DATA_20
        && script[22] == OP_EQUAL
    {
        let mut h = [0u8; 20];
        h.copy_from_slice(&script[2..22]);
        Some(h)
    } else {
        None
    }
}

/// Build a 26-byte v0 stake-tagged P2PKH script (`<tag> DUP HASH160 <20> EQUALVERIFY CHECKSIG`).
pub fn stake_p2pkh_script(tag: StakeTag, hash160: &[u8; 20]) -> [u8; 26] {
    let mut s = [0u8; 26];
    s[0] = tag.opcode();
    s[1..26].copy_from_slice(&p2pkh_script(hash160));
    s
}

/// Build a 24-byte v0 stake-tagged P2SH script (`<tag> HASH160 <20> EQUAL`).
pub fn stake_p2sh_script(tag: StakeTag, hash160: &[u8; 20]) -> [u8; 24] {
    let mut s = [0u8; 24];
    s[0] = tag.opcode();
    s[1..24].copy_from_slice(&p2sh_script(hash160));
    s
}

/// Parse a v0 stake-tagged P2PKH (26-byte) or P2SH (24-byte) output script.
pub fn parse_stake_script(script: &[u8]) -> Option<(StakeTag, AddressKind, [u8; 20])> {
    let (&first, rest) = script.split_first()?;
    let tag = StakeTag::from_opcode(first)?;
    if let Some(h) = p2pkh_hash160(rest) {
        return Some((tag, AddressKind::P2pkh, h));
    }
    p2sh_hash160(rest).map(|h| (tag, AddressKind::P2sh, h))
}

/// Parse a canonical 32-byte v0 `SStx` ticket reward commitment script
/// (`OP_RETURN OP_DATA_30 <30-byte payload>`).
///
/// Layout of the 30-byte pushed payload:
/// - bytes `0..20`: 20-byte reward `hash160`
/// - bytes `20..28`: little-endian `u64` amount with MSB (`1 << 63`) marking P2SH
/// - bytes `28..30`: little-endian `u16` vote/revocation fee limits
///
/// Trailing bytes beyond the 30-byte commitment are refused so a hardware
/// signer cannot blind-sign unreviewed `OP_RETURN` data.
pub fn parse_sstx_commitment(script: &[u8]) -> Option<SstxCommitment> {
    if script.len() != 32 || script[0] != OP_RETURN || script[1] != OP_DATA_30 {
        return None;
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&script[2..22]);
    let raw_amount = u64::from_le_bytes(script[22..30].try_into().ok()?);
    let kind = if raw_amount & COMMIT_P2SH_FLAG != 0 {
        AddressKind::P2sh
    } else {
        AddressKind::P2pkh
    };
    let amount = (raw_amount & !COMMIT_P2SH_FLAG) as i64;
    let fee_limits = u16::from_le_bytes(script[30..32].try_into().ok()?);
    Some(SstxCommitment {
        kind,
        hash,
        amount,
        fee_limits,
    })
}

/// Build a canonical 32-byte `SStx` reward commitment script.
pub fn build_sstx_commitment_script(
    kind: AddressKind,
    hash: &[u8; 20],
    amount: i64,
    fee_limits: u16,
) -> Result<[u8; 32], Error> {
    if amount < 0 {
        return Err(Error::InvalidRequest("negative ticket commitment amount"));
    }
    let mut raw_amount = amount as u64;
    if kind == AddressKind::P2sh {
        raw_amount |= COMMIT_P2SH_FLAG;
    }
    let mut s = [0u8; 32];
    s[0] = OP_RETURN;
    s[1] = OP_DATA_30;
    s[2..22].copy_from_slice(hash);
    s[22..30].copy_from_slice(&raw_amount.to_le_bytes());
    s[30..32].copy_from_slice(&fee_limits.to_le_bytes());
    Ok(s)
}

/// Extract the payload bytes from a canonical v0 `OP_RETURN` null-data script.
pub fn parse_op_return_data(script: &[u8]) -> Option<&[u8]> {
    if script.first().copied()? != OP_RETURN {
        return None;
    }
    if script.len() == 1 {
        return Some(&[]);
    }
    let op = script[1];
    match op {
        0x00 if script.len() == 2 => Some(&[]),
        0x01..=0x4b => {
            let len = op as usize;
            (script.len() == 2 + len).then_some(&script[2..])
        }
        OP_PUSHDATA1 => {
            let len = *script.get(2)? as usize;
            (len >= 0x4c && script.len() == 3 + len).then_some(&script[3..])
        }
        OP_PUSHDATA2 => {
            let len = u16::from_le_bytes(script.get(2..4)?.try_into().ok()?) as usize;
            (len > 0xff && script.len() == 4 + len).then_some(&script[4..])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    const HASH160: [u8; 20] = [
        0x27, 0x89, 0xd5, 0x8c, 0xfa, 0x09, 0x57, 0xd2, 0x06, 0xf0, 0x25, 0xc2, 0xaf, 0x05, 0x6f,
        0xc8, 0xa7, 0x7c, 0xeb, 0xb0,
    ];

    #[test]
    fn p2pkh_script_matches_dcrd() {
        // dcrd payScript: 76a914<hash160>88ac
        let s = p2pkh_script(&HASH160);
        let hex: String = s.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "76a9142789d58cfa0957d206f025c2af056fc8a77cebb088ac");
    }

    #[test]
    fn decode_roundtrip_all_networks() {
        for net in Network::ALL {
            for addr in [Address::p2pkh(HASH160, net), Address::p2sh(HASH160, net)] {
                let s = addr.encode();
                assert_eq!(Address::decode(&s).unwrap(), addr, "{s}");
            }
        }
    }

    #[test]
    fn script_classification_roundtrip() {
        let a = Address::p2pkh(HASH160, Network::Mainnet);
        assert_eq!(
            Address::from_script(&a.pk_script(), Network::Mainnet),
            Some(a)
        );
        let b = Address::p2sh(HASH160, Network::Mainnet);
        assert_eq!(
            Address::from_script(&b.pk_script(), Network::Mainnet),
            Some(b)
        );
        assert_eq!(Address::from_script(&[0u8; 25], Network::Mainnet), None);
    }

    #[test]
    fn sstx_commitment_rejects_trailing_bytes() {
        let canonical =
            build_sstx_commitment_script(AddressKind::P2pkh, &HASH160, 100_000_000, 0x0102)
                .unwrap();
        let parsed = parse_sstx_commitment(&canonical).unwrap();
        assert_eq!(parsed.amount, 100_000_000);
        assert_eq!(parsed.fee_limits, 0x0102);

        // Append 1 trailing byte inside OP_RETURN push -> must be rejected.
        let mut padded = canonical.to_vec();
        padded[1] = 31;
        padded.push(0xaa);
        assert!(parse_sstx_commitment(&padded).is_none());
    }

    #[test]
    fn sstx_commitment_p2sh_and_stake_p2sh_roundtrip() {
        let script =
            build_sstx_commitment_script(AddressKind::P2sh, &HASH160, 4_250_000_000, 0x5659)
                .unwrap();
        let parsed = parse_sstx_commitment(&script).unwrap();
        assert_eq!(parsed.kind, AddressKind::P2sh);
        assert_eq!(parsed.hash, HASH160);
        assert_eq!(parsed.amount, 4_250_000_000);
        assert_eq!(parsed.fee_limits, 0x5659);
        assert_eq!(
            parsed.address(Network::Mainnet),
            Address::p2sh(HASH160, Network::Mainnet)
        );
        // Negative amounts are refused.
        assert!(matches!(
            build_sstx_commitment_script(AddressKind::P2pkh, &HASH160, -1, 0),
            Err(Error::InvalidRequest("negative ticket commitment amount"))
        ));

        for tag in [
            StakeTag::Sstx,
            StakeTag::Ssgen,
            StakeTag::Ssrtx,
            StakeTag::SstxChange,
        ] {
            let p2sh = stake_p2sh_script(tag, &HASH160);
            assert_eq!(
                parse_stake_script(&p2sh),
                Some((tag, AddressKind::P2sh, HASH160))
            );
            let p2pkh = stake_p2pkh_script(tag, &HASH160);
            assert_eq!(
                parse_stake_script(&p2pkh),
                Some((tag, AddressKind::P2pkh, HASH160))
            );
        }
        assert!(parse_stake_script(&[0x76, 0xa9]).is_none());
    }

    #[test]
    fn parse_op_return_data_edge_cases() {
        // Non-OP_RETURN or empty script.
        assert_eq!(parse_op_return_data(&[]), None);
        assert_eq!(parse_op_return_data(&[0x76]), None);

        // Bare OP_RETURN and OP_RETURN OP_0.
        assert_eq!(parse_op_return_data(&[OP_RETURN]), Some(&[][..]));
        assert_eq!(parse_op_return_data(&[OP_RETURN, 0x00]), Some(&[][..]));
        assert_eq!(parse_op_return_data(&[OP_RETURN, 0x00, 0x01]), None);

        // Direct push (1..=75 bytes).
        assert_eq!(
            parse_op_return_data(&[OP_RETURN, 0x03, 1, 2, 3]),
            Some(&[1u8, 2, 3][..])
        );
        // Truncated and trailing bytes refused.
        assert_eq!(parse_op_return_data(&[OP_RETURN, 0x03, 1, 2]), None);
        assert_eq!(parse_op_return_data(&[OP_RETURN, 0x02, 1, 2, 3]), None);

        // OP_PUSHDATA1 minimal (>= 0x4c) accepted; non-minimal (< 0x4c) refused.
        let mut pd1 = alloc::vec![OP_RETURN, OP_PUSHDATA1, 0x4c];
        pd1.extend_from_slice(&[0xab; 0x4c]);
        assert_eq!(parse_op_return_data(&pd1), Some(&[0xab; 0x4c][..]));
        let mut pd1_non_min = alloc::vec![OP_RETURN, OP_PUSHDATA1, 0x4b];
        pd1_non_min.extend_from_slice(&[0xab; 0x4b]);
        assert_eq!(parse_op_return_data(&pd1_non_min), None);
        // Truncated OP_PUSHDATA1.
        assert_eq!(parse_op_return_data(&[OP_RETURN, OP_PUSHDATA1]), None);
        assert_eq!(parse_op_return_data(&pd1[..pd1.len() - 1]), None);

        // OP_PUSHDATA2 minimal (> 0xff) accepted; non-minimal (<= 0xff) refused.
        let mut pd2 = alloc::vec![OP_RETURN, OP_PUSHDATA2, 0x00, 0x01]; // len = 256
        pd2.extend_from_slice(&[0xcd; 256]);
        assert_eq!(parse_op_return_data(&pd2), Some(&[0xcd; 256][..]));
        let mut pd2_non_min = alloc::vec![OP_RETURN, OP_PUSHDATA2, 0xff, 0x00]; // len = 255
        pd2_non_min.extend_from_slice(&[0xcd; 255]);
        assert_eq!(parse_op_return_data(&pd2_non_min), None);
        // Truncated OP_PUSHDATA2.
        assert_eq!(parse_op_return_data(&[OP_RETURN, OP_PUSHDATA2, 0x00]), None);
        assert_eq!(parse_op_return_data(&pd2[..pd2.len() - 1]), None);
    }
}
