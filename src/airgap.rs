// SPDX-License-Identifier: ISC
//! Air-gapped interchange format between a watch-only Decred companion wallet
//! (online, builds the tx) and an offline signer.
//!
//! Decred has no PSBT, so this is a minimal CBOR package. The companion, as a
//! watch-only wallet, knows every input's prevout script, amount, and the
//! derivation path of the key that owns it — everything the signer needs. The
//! device independently recomputes addresses/amounts for on-screen review, so a
//! malicious or buggy companion cannot redirect funds without the user seeing it.
//!
//! Transport:
//!   * QR  → wrap [`encode_sign_request`] bytes in UR type `dcr-sign-request`;
//!     return `dcr-signed-tx` (the broadcast-ready full tx).
//!   * SD  → write the same bytes as `unsigned.dcrtx` / `signed.dcrtx`.
//!
//! The format is shared with the KeyOS and Keystone Decred signers, so one
//! companion implementation serves every device. This is format version 3;
//! bump [`FORMAT_VERSION`] on any breaking change.
//!
//! # Why version 3 exists
//!
//! Version 3 is version 2's security model in under a third of the bytes —
//! measured 3.5× smaller at any realistic input count. Nothing about what the
//! device verifies changed; only the encoding did.
//!
//! Two things were wasteful. First, every byte-valued field was declared
//! `#[n(..)]`, which makes minicbor emit a CBOR **array of integers** rather than
//! a byte string — so each byte ≥ 0x18 costs two bytes on the wire, very nearly
//! doubling the dominant payload (hashes, scripts, funding transactions). They now
//! carry `#[cbor(n(..), with = "minicbor::bytes")]` and encode as real byte
//! strings. Note that `#[b(..)]` is *not* the way to ask for this: in minicbor it
//! marks a field as borrowed from the input, and on an owned type it silently
//! changes nothing.
//!
//! Second, [`InputMeta::prev_tx_prefix`] used to carry the *full* funding
//! transaction. A Decred txid is `blake256` over the **prefix** serialization
//! alone, so the witness — signature scripts, which are the bulk of a
//! transaction — was transmitted and then ignored. Only the prefix is carried
//! now, which is around 40% of the bytes and verifies exactly as much.
//!
//! On a QR-transported package these compound. Measured over identical content,
//! with a typical 2-in/2-out P2PKH funding transaction per input:
//!
//! ```text
//! inputs      v2        v3     ratio    QR frames @400 B
//!      1    1007 B    331 B    3.04x     3 ->   1
//!      3    2756 B    823 B    3.35x     7 ->   3
//!     10    8868 B   2545 B    3.48x    23 ->   7
//!   1000  873228 B  247815 B   3.52x  2184 -> 620
//! ```
//!
//! Versions 1 and 2 are both REFUSED, for the reason spelled out below. Neither
//! shipped with a companion that emits it, so nothing in circulation breaks.
//!
//! # Why version 2 existed
//!
//! Decred's signature hash does not commit to input amounts (see
//! [`crate::sighash`]). In a version 1 package the only source for an input's
//! value is [`InputMeta::value_in`], which the companion simply asserts. A
//! hostile companion can therefore understate `value_in`, so the device shows a
//! small fee, and dcrd's mempool then *rewrites* the value from the utxo set
//! before computing the real fee (`internal/mempool/mempool.go`), paying the
//! difference to the miner. No device-side check on version 1 data can detect
//! this, because every number involved comes from the same untrusted source.
//!
//! Version 2 closes it by carrying the funding transaction for each input
//! ([`InputMeta::prev_tx_prefix`]) so the device can verify `value_in` and
//! `prev_script` against a hash it computes itself, and by carrying the
//! derivation path of change outputs ([`OutputMeta::branch`] /
//! [`OutputMeta::index`]) so ownership is proven rather than guessed by an
//! address scan.
//!
//! Version 1 packages are REFUSED outright. Accepting them would defeat the
//! purpose: the sender chooses the version, so a hostile companion would simply
//! send version 1 to reach the unverifiable path, leaving the amount attack
//! fully exploitable behind a warning the user has to notice. Verification is
//! worth only as much as the refusal of unverified packages.
//!
//! Nothing is lost by refusing: version 1 shipped with no companion that emits
//! it, so there are no such packages in circulation. The same goes for version 2,
//! which version 3 supersedes on encoding grounds alone.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use minicbor::data::Type as CborType;
use minicbor::{Decode, Decoder, Encode, Encoder};
use secp256k1::{All, Secp256k1};

use crate::Error;
use crate::address::{
    Address, AddressKind, OP_SSTX, StakeTag, p2pkh_hash160, p2pkh_script, parse_op_return_data,
    parse_sstx_commitment, parse_stake_script, stake_p2pkh_script,
};
use crate::blake256::sum256_public;
use crate::hashing::hash160;
use crate::hd::{
    BRANCH_EXTERNAL, BRANCH_INTERNAL, ExtPrivKey, ExtPubKey, PrivBranchDeriver, PubBranchDeriver,
};
use crate::message::{COMPACT_SIGNATURE_LEN, sign_message};
use crate::network::Network;
use crate::sighash::WitnessSighashCursor;
use crate::sign::{MAX_P2PKH_SIG_SCRIPT_LEN, sign_sighash_to_buf, verify_secret_matches_script};
use crate::tx::{
    MAX_TX_IN_SEQUENCE, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, SER_FULL, SER_NO_WITNESS,
    put_varint, varint_size,
};

/// Version of the CBOR package layout. This is the ONLY version accepted; see
/// the module docs for why accepting version 1 would reopen the amount attack.
pub const FORMAT_VERSION: u8 = 3;

/// Version of the CBOR message-signing package layout.
pub const MESSAGE_FORMAT_VERSION: u8 = 1;

/// Maximum plaintext/binary message length accepted by [`decode_message_sign_request`].
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

/// Maximum inputs allowed in a Decred `SStx` ticket purchase transaction (`dcrd` `MaxInputsPerSStx`).
pub const MAX_INPUTS_PER_SSTX: usize = 64;

/// Maximum output `pk_script` length accepted by [`SignRequest::validate`]
/// (`dcrd` `txscript.MaxScriptSize`, 16 KiB).
pub const MAX_SCRIPT_BYTES: usize = 16 * 1024;

/// Kind of Decred transaction carried by a [`SignRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    /// Standard regular-tree spend (`OP_RETURN` memos allowed when `value == 0`).
    Regular,
    /// Proof-of-Stake ticket purchase (`SStx`: `OP_SSTX` voting output +
    /// `(OP_RETURN commitment, OP_SSTXCHANGE)` output pairs).
    TicketPurchase,
}

/// Decoded reward commitment inside a [`TicketPurchaseSummary`].
///
/// Deliberately not `#[non_exhaustive]`: callers that destructure this stop
/// compiling when a new security-relevant property is added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketCommitmentSummary {
    /// Reward payout address encoded for the transaction's network.
    pub reward_address: String,
    /// True when the device cryptographically proved it owns `reward_address`
    /// via the commitment output's derivation path (`branch`/`index`).
    ///
    /// When `false`, the companion did not supply a verifiable derivation path
    /// for the ticket reward destination (for example, an external/P2SH reward
    /// address or a companion that omits commitment paths), and firmware should
    /// warn the user prominently before confirming.
    pub reward_is_own: bool,
    /// Committed contribution amount in atoms (P2SH flag bit cleared).
    pub committed_amount: i64,
    /// Raw encoded vote/revocation fee limits word from the commitment script.
    pub fee_limits: u16,
}

/// On-device review details for a Decred `SStx` ticket purchase transaction.
///
/// Deliberately not `#[non_exhaustive]`: callers that destructure this stop
/// compiling when a new security-relevant property is added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketPurchaseSummary {
    /// Ticket price locked in output 0 (`OP_SSTX`), in atoms.
    pub ticket_price: i64,
    /// Address receiving voting rights (`OP_SSTX` output 0).
    pub voting_address: String,
    /// True when the device cryptographically proved it owns `voting_address`
    /// via output 0's derivation path (solo staking). `false` for VSP or other
    /// external voting addresses.
    pub voting_is_own: bool,
    /// Reward commitments (one per input).
    pub commitments: Vec<TicketCommitmentSummary>,
}

/// Fees at or below this are always allowed regardless of proportion, so that
/// dust consolidation — where the fee is legitimately a large share of a small
/// total — still works. 0.001 DCR.
pub const FEE_ALWAYS_ALLOWED_ATOMS: i64 = 100_000;

/// Above [`FEE_ALWAYS_ALLOWED_ATOMS`], refuse a fee exceeding `1 / N` of the
/// declared input total. Catches a companion that asks the user to approve an
/// openly absurd fee.
///
/// This is NOT a defence against the version 1 amount-understatement described
/// in the module docs: there the declared fee is small and only becomes large
/// after dcrd substitutes the true input values. Only the
/// [`InputMeta::prev_tx_prefix`] verification addresses that.
pub const MAX_FEE_FRACTION_DIVISOR: i64 = 20;

/// One input to be signed, with the metadata only an online wallet has.
#[derive(Clone, Debug)]
pub struct InputMeta {
    /// Prevout transaction hash (internal byte order).
    pub prev_hash: [u8; 32],
    /// Prevout output index.
    pub prev_index: u32,
    /// Prevout tree (0 = regular, 1 = mature stake-tree outputs such as
    /// `OP_SSTXCHANGE`, `OP_SSGEN`, or `OP_SSRTX`).
    pub tree: u8,
    /// Input sequence number.
    pub sequence: u32,
    /// Value of the output being spent, in atoms.
    pub value_in: i64,
    /// Account-relative path suffix `[branch, index]`; the device prepends
    /// `m/44'/coin'/account'`.
    pub branch: u32,
    /// Address index below the branch.
    pub index: u32,
    /// Prevout pkScript. For `tree == 0` the device verifies this equals
    /// `p2pkh(hash160(pubkey))`; for `tree == 1` it verifies the mature
    /// stake-tagged P2PKH script (`OP_SSTXCHANGE`, `OP_SSGEN`, or `OP_SSRTX`).
    pub prev_script: Vec<u8>,
    /// REQUIRED: the **prefix** serialization (dcrd `TxSerializeNoWitness`) of the
    /// funding transaction that created this input's prevout.
    ///
    /// This is what makes [`InputMeta::value_in`] verifiable. The device computes
    /// `blake256` over these bytes — which is precisely how a Decred txid is
    /// defined — and requires the result to equal [`InputMeta::prev_hash`], then
    /// requires the referenced output's value and script to equal `value_in` and
    /// `prev_script`. Without it the amounts are unverifiable assertions; see the
    /// module docs.
    ///
    /// The prefix, not the full transaction: the witness carries signature scripts
    /// that the txid does not commit to and that say nothing about what the
    /// prevout paid, so transmitting them cost roughly 60% of these bytes for no
    /// verification value. Version 2 sent the full transaction. A full
    /// serialization is refused here, rather than tolerated, because the prefix
    /// check in [`SignRequest::verify_prev_txs`] rejects a serialization-type
    /// word that is not `TxSerializeNoWitness`, the same rule
    /// [`MsgTx::parse_prefix`] enforces.
    ///
    /// Typed `Option` only for wire mechanics and diagnostics, never as licence to
    /// omit it: the encoder omits a trailing `None`, and keeping the field optional
    /// lets a package that leaves it out fail in [`SignRequest::validate`] with a
    /// specific "input without prev_tx_prefix" error rather than an opaque CBOR
    /// decode failure. `validate` rejects `None` unconditionally.
    pub prev_tx_prefix: Option<Vec<u8>>,
}

/// One output, for both the wire tx and on-device display.
#[derive(Clone, Debug)]
pub struct OutputMeta {
    /// Amount in atoms.
    pub value: i64,
    /// Script version (0 for all standard scripts).
    pub version: u16,
    /// The public key script.
    pub pk_script: Vec<u8>,
    /// True if this output pays back to our own wallet (regular change,
    /// `OP_SSTXCHANGE`, or an owned P2PKH `SStx` reward commitment / solo
    /// voting output). Advisory on its own — the device proves ownership
    /// itself (see [`SignRequest::review_owned`]).
    ///
    /// Must agree with the presence of [`OutputMeta::branch`]: an owned output
    /// carries its path, an external output does not. A package where the two
    /// disagree is malformed and refused, which is what removes the old
    /// ambiguity between "provably not ours" and "not found inside the scan
    /// window".
    pub is_change: bool,
    /// REQUIRED when [`OutputMeta::is_change`] is true (since format version 2),
    /// absent otherwise: the branch of the key that owns this output.
    ///
    /// Lets the device prove ownership with one derivation instead of scanning a
    /// window of addresses guessed from the input indices. That scan is what
    /// misclassified change beyond the window as an external recipient.
    pub branch: Option<u32>,
    /// Address index below [`OutputMeta::branch`]. Present exactly when
    /// `branch` is.
    pub index: Option<u32>,
}

/// The unsigned-transaction package a companion hands the signer.
#[derive(Clone, Debug)]
pub struct SignRequest {
    /// Package layout version; must equal [`FORMAT_VERSION`].
    pub format_version: u8,
    /// Transaction version for the assembled tx.
    pub tx_version: u16,
    /// BIP44 account the inputs belong to.
    pub account: u32,
    /// Transaction lock time.
    pub lock_time: u32,
    /// Transaction expiry height (0 = none).
    pub expiry: u32,
    /// Inputs to sign.
    pub inputs: Vec<InputMeta>,
    /// Outputs of the transaction.
    pub outputs: Vec<OutputMeta>,
    /// OPTIONAL (added without a format bump, back at version 1; a package that
    /// omits it decodes with `None`): BIP32 fingerprint of the ACCOUNT key this
    /// request was built against (first 4 bytes of hash160 of the account's
    /// compressed pubkey). Lets a device detect "wrong wallet open" with a friendly
    /// message instead of a late [`Error::ScriptMismatch`]. Never required;
    /// never a security control — the prev_script re-derivation remains the
    /// fund protector.
    pub account_fp: Option<[u8; 4]>,
    /// OPTIONAL (additive slot 8, omitted for Mainnet so v3 Mainnet packages
    /// remain byte-identical): wire network ID (`0` = Mainnet, `1` = Testnet3,
    /// `2` = Simnet, `3` = Regnet). Absent means [`Network::Mainnet`].
    pub network: Option<u8>,
}

/// Maximum CBOR container nesting depth accepted when skipping unknown trailing
/// elements inside an airgap struct.
const MAX_SKIP_DEPTH: usize = 8;

/// Maximum cumulative CBOR items skipped across unknown trailing elements in a
/// single airgap package.
const MAX_SKIP_ITEMS: usize = 64;

#[derive(Clone, Copy)]
enum SkipFrame {
    Definite(u64),
    ArrayIndef,
    MapIndefKey,
    MapIndefVal,
}

fn take_skip_item(budget: &mut usize, pos: usize) -> Result<(), minicbor::decode::Error> {
    if *budget == 0 {
        return Err(minicbor::decode::Error::message("CBOR skip budget exceeded").at(pos));
    }
    *budget -= 1;
    Ok(())
}

/// Skip one CBOR data item in O(1) stack with zero heap allocations, enforcing
/// strict nesting depth (`MAX_SKIP_DEPTH`) and cumulative item (`budget`) caps.
///
/// Unlike `minicbor::Decoder::skip`, this never allocates a `Vec` stack and
/// therefore cannot be driven into multi-megabyte heap amplification by deeply
/// nested indefinite containers in an ignored trailing slot.
fn skip_bounded(d: &mut Decoder<'_>, budget: &mut usize) -> Result<(), minicbor::decode::Error> {
    let mut stack = [SkipFrame::Definite(0); MAX_SKIP_DEPTH];
    stack[0] = SkipFrame::Definite(1);
    let mut depth = 1usize;

    while depth > 0 {
        let top = stack[depth - 1];
        if d.datatype()? == CborType::Break {
            match top {
                SkipFrame::ArrayIndef | SkipFrame::MapIndefKey => {
                    d.set_position(d.position() + 1);
                    depth -= 1;
                    continue;
                }
                SkipFrame::Definite(_) | SkipFrame::MapIndefVal => {
                    return Err(
                        minicbor::decode::Error::message("unexpected CBOR break").at(d.position())
                    );
                }
            }
        }

        match &mut stack[depth - 1] {
            SkipFrame::Definite(rem) => {
                *rem -= 1;
                if *rem == 0 {
                    depth -= 1;
                }
            }
            SkipFrame::ArrayIndef => {}
            SkipFrame::MapIndefKey => stack[depth - 1] = SkipFrame::MapIndefVal,
            SkipFrame::MapIndefVal => stack[depth - 1] = SkipFrame::MapIndefKey,
        }

        loop {
            let pos = d.position();
            take_skip_item(budget, pos)?;
            match d.datatype()? {
                CborType::Tag => {
                    d.tag()?;
                    continue;
                }
                CborType::Bool => {
                    d.bool()?;
                }
                CborType::Null => {
                    d.null()?;
                }
                CborType::Undefined => {
                    d.undefined()?;
                }
                CborType::U8 | CborType::U16 | CborType::U32 | CborType::U64 => {
                    d.u64()?;
                }
                CborType::I8 | CborType::I16 | CborType::I32 | CborType::I64 | CborType::Int => {
                    d.int()?;
                }
                CborType::F16 => {
                    let end = pos
                        .checked_add(3)
                        .filter(|&end| end <= d.input().len())
                        .ok_or_else(minicbor::decode::Error::end_of_input)?;
                    d.set_position(end);
                }
                CborType::F32 => {
                    d.f32()?;
                }
                CborType::F64 => {
                    d.f64()?;
                }
                CborType::Simple => {
                    d.simple()?;
                }
                CborType::Bytes => {
                    d.bytes()?;
                }
                CborType::BytesIndef => {
                    for chunk in d.bytes_iter()? {
                        chunk?;
                        take_skip_item(budget, pos)?;
                    }
                }
                CborType::String => {
                    d.str()?;
                }
                CborType::StringIndef => {
                    for chunk in d.str_iter()? {
                        chunk?;
                        take_skip_item(budget, pos)?;
                    }
                }
                CborType::Array => {
                    let n = d.array()?.expect("definite array");
                    if n > 0 {
                        if depth >= MAX_SKIP_DEPTH {
                            return Err(minicbor::decode::Error::message(
                                "CBOR skip nesting too deep",
                            )
                            .at(pos));
                        }
                        stack[depth] = SkipFrame::Definite(n);
                        depth += 1;
                    }
                }
                CborType::ArrayIndef => {
                    let _ = d.array()?;
                    if depth >= MAX_SKIP_DEPTH {
                        return Err(
                            minicbor::decode::Error::message("CBOR skip nesting too deep").at(pos),
                        );
                    }
                    stack[depth] = SkipFrame::ArrayIndef;
                    depth += 1;
                }
                CborType::Map => {
                    let n = d.map()?.expect("definite map");
                    let items = n.checked_mul(2).ok_or_else(|| {
                        minicbor::decode::Error::message("CBOR map size overflow").at(pos)
                    })?;
                    if items > 0 {
                        if depth >= MAX_SKIP_DEPTH {
                            return Err(minicbor::decode::Error::message(
                                "CBOR skip nesting too deep",
                            )
                            .at(pos));
                        }
                        stack[depth] = SkipFrame::Definite(items);
                        depth += 1;
                    }
                }
                CborType::MapIndef => {
                    let _ = d.map()?;
                    if depth >= MAX_SKIP_DEPTH {
                        return Err(
                            minicbor::decode::Error::message("CBOR skip nesting too deep").at(pos),
                        );
                    }
                    stack[depth] = SkipFrame::MapIndefKey;
                    depth += 1;
                }
                other => {
                    return Err(minicbor::decode::Error::type_mismatch(other).at(pos));
                }
            }
            break;
        }
    }
    Ok(())
}

/// Check whether a CBOR array still has another element at slot `slot`.
/// For indefinite arrays, consumes the closing `Break` byte when reached.
fn array_has_next(
    d: &mut Decoder<'_>,
    arr_len: Option<u64>,
    slot: u64,
) -> Result<bool, minicbor::decode::Error> {
    match arr_len {
        Some(len) => Ok(slot < len),
        None => {
            if d.datatype()? == CborType::Break {
                d.set_position(d.position() + 1);
                Ok(false)
            } else {
                Ok(true)
            }
        }
    }
}

/// Skip all remaining unknown trailing elements in a CBOR struct array starting
/// at `next_slot` (and consume the `Break` byte for indefinite arrays).
fn skip_trailing_fields(
    d: &mut Decoder<'_>,
    arr_len: Option<u64>,
    mut slot: u64,
    budget: &mut usize,
) -> Result<(), minicbor::decode::Error> {
    while array_has_next(d, arr_len, slot)? {
        skip_bounded(d, budget)?;
        slot += 1;
    }
    Ok(())
}

fn require_slot(
    d: &mut Decoder<'_>,
    arr_len: Option<u64>,
    slot: u64,
) -> Result<(), minicbor::decode::Error> {
    if array_has_next(d, arr_len, slot)? {
        Ok(())
    } else {
        Err(minicbor::decode::Error::message("missing required CBOR field").at(d.position()))
    }
}

fn decode_fixed_bytes<const N: usize>(
    d: &mut Decoder<'_>,
) -> Result<[u8; N], minicbor::decode::Error> {
    let pos = d.position();
    let bytes = d.bytes()?;
    bytes
        .try_into()
        .map_err(|_| minicbor::decode::Error::message("invalid CBOR byte-array length").at(pos))
}

fn decode_opt_fixed_bytes<const N: usize>(
    d: &mut Decoder<'_>,
) -> Result<Option<[u8; N]>, minicbor::decode::Error> {
    if d.datatype()? == CborType::Null {
        d.null()?;
        Ok(None)
    } else {
        decode_fixed_bytes::<N>(d).map(Some)
    }
}

fn decode_opt_bytes(d: &mut Decoder<'_>) -> Result<Option<Vec<u8>>, minicbor::decode::Error> {
    if d.datatype()? == CborType::Null {
        d.null()?;
        Ok(None)
    } else {
        Ok(Some(d.bytes()?.to_vec()))
    }
}

fn decode_opt_u32(d: &mut Decoder<'_>) -> Result<Option<u32>, minicbor::decode::Error> {
    if d.datatype()? == CborType::Null {
        d.null()?;
        Ok(None)
    } else {
        d.u32().map(Some)
    }
}

fn decode_opt_u8(d: &mut Decoder<'_>) -> Result<Option<u8>, minicbor::decode::Error> {
    if d.datatype()? == CborType::Null {
        d.null()?;
        Ok(None)
    } else {
        d.u8().map(Some)
    }
}

impl InputMeta {
    fn decode_with_budget(
        d: &mut Decoder<'_>,
        budget: &mut usize,
    ) -> Result<Self, minicbor::decode::Error> {
        let arr_len = d.array()?;
        require_slot(d, arr_len, 0)?;
        let prev_hash = decode_fixed_bytes::<32>(d)?;
        require_slot(d, arr_len, 1)?;
        let prev_index = d.u32()?;
        require_slot(d, arr_len, 2)?;
        let tree = d.u8()?;
        require_slot(d, arr_len, 3)?;
        let sequence = d.u32()?;
        require_slot(d, arr_len, 4)?;
        let value_in = d.i64()?;
        require_slot(d, arr_len, 5)?;
        let branch = d.u32()?;
        require_slot(d, arr_len, 6)?;
        let index = d.u32()?;
        require_slot(d, arr_len, 7)?;
        let prev_script = d.bytes()?.to_vec();
        let prev_tx_prefix = if array_has_next(d, arr_len, 8)? {
            let v = decode_opt_bytes(d)?;
            skip_trailing_fields(d, arr_len, 9, budget)?;
            v
        } else {
            None
        };
        Ok(InputMeta {
            prev_hash,
            prev_index,
            tree,
            sequence,
            value_in,
            branch,
            index,
            prev_script,
            prev_tx_prefix,
        })
    }
}

impl<C> Encode<C> for InputMeta {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let len = if self.prev_tx_prefix.is_some() { 9 } else { 8 };
        e.array(len)?;
        e.bytes(&self.prev_hash)?;
        e.u32(self.prev_index)?;
        e.u8(self.tree)?;
        e.u32(self.sequence)?;
        e.i64(self.value_in)?;
        e.u32(self.branch)?;
        e.u32(self.index)?;
        e.bytes(&self.prev_script)?;
        if let Some(ref prefix) = self.prev_tx_prefix {
            e.bytes(prefix)?;
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for InputMeta {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        let mut budget = MAX_SKIP_ITEMS;
        Self::decode_with_budget(d, &mut budget)
    }
}

impl OutputMeta {
    fn decode_with_budget(
        d: &mut Decoder<'_>,
        budget: &mut usize,
    ) -> Result<Self, minicbor::decode::Error> {
        let arr_len = d.array()?;
        require_slot(d, arr_len, 0)?;
        let value = d.i64()?;
        require_slot(d, arr_len, 1)?;
        let version = d.u16()?;
        require_slot(d, arr_len, 2)?;
        let pk_script = d.bytes()?.to_vec();
        require_slot(d, arr_len, 3)?;
        let is_change = d.bool()?;
        let (branch, index) = if array_has_next(d, arr_len, 4)? {
            let b = decode_opt_u32(d)?;
            if array_has_next(d, arr_len, 5)? {
                let idx = decode_opt_u32(d)?;
                skip_trailing_fields(d, arr_len, 6, budget)?;
                (b, idx)
            } else {
                (b, None)
            }
        } else {
            (None, None)
        };
        Ok(OutputMeta {
            value,
            version,
            pk_script,
            is_change,
            branch,
            index,
        })
    }
}

impl<C> Encode<C> for OutputMeta {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let len = if self.index.is_some() {
            6
        } else if self.branch.is_some() {
            5
        } else {
            4
        };
        e.array(len)?;
        e.i64(self.value)?;
        e.u16(self.version)?;
        e.bytes(&self.pk_script)?;
        e.bool(self.is_change)?;
        if len >= 5 {
            match self.branch {
                Some(b) => e.u32(b)?,
                None => e.null()?,
            };
        }
        if len >= 6 {
            match self.index {
                Some(idx) => e.u32(idx)?,
                None => e.null()?,
            };
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for OutputMeta {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        let mut budget = MAX_SKIP_ITEMS;
        Self::decode_with_budget(d, &mut budget)
    }
}

impl SignRequest {
    fn decode_after_version(
        d: &mut Decoder<'_>,
        arr_len: Option<u64>,
        format_version: u8,
        budget: &mut usize,
    ) -> Result<Self, minicbor::decode::Error> {
        require_slot(d, arr_len, 1)?;
        let tx_version = d.u16()?;
        require_slot(d, arr_len, 2)?;
        let account = d.u32()?;
        require_slot(d, arr_len, 3)?;
        let lock_time = d.u32()?;
        require_slot(d, arr_len, 4)?;
        let expiry = d.u32()?;
        require_slot(d, arr_len, 5)?;
        let inputs =
            decode_vec_bounded::<InputMeta, MAX_INPUTS>(d, budget, InputMeta::decode_with_budget)?;
        require_slot(d, arr_len, 6)?;
        let outputs = decode_vec_bounded::<OutputMeta, MAX_OUTPUTS>(
            d,
            budget,
            OutputMeta::decode_with_budget,
        )?;
        let (account_fp, network) = if array_has_next(d, arr_len, 7)? {
            let fp = decode_opt_fixed_bytes::<4>(d)?;
            if array_has_next(d, arr_len, 8)? {
                let net = decode_opt_u8(d)?;
                skip_trailing_fields(d, arr_len, 9, budget)?;
                (fp, net)
            } else {
                (fp, None)
            }
        } else {
            (None, None)
        };
        Ok(SignRequest {
            format_version,
            tx_version,
            account,
            lock_time,
            expiry,
            inputs,
            outputs,
            account_fp,
            network,
        })
    }
}

impl<C> Encode<C> for SignRequest {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let len = if self.network.is_some() {
            9
        } else if self.account_fp.is_some() {
            8
        } else {
            7
        };
        e.array(len)?;
        e.u8(self.format_version)?;
        e.u16(self.tx_version)?;
        e.u32(self.account)?;
        e.u32(self.lock_time)?;
        e.u32(self.expiry)?;
        e.array(self.inputs.len() as u64)?;
        for inp in &self.inputs {
            inp.encode(e, ctx)?;
        }
        e.array(self.outputs.len() as u64)?;
        for out in &self.outputs {
            out.encode(e, ctx)?;
        }
        if len >= 8 {
            match self.account_fp {
                Some(ref fp) => e.bytes(fp)?,
                None => e.null()?,
            };
        }
        if len >= 9 {
            match self.network {
                Some(net) => e.u8(net)?,
                None => e.null()?,
            };
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for SignRequest {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        let arr_len = d.array()?;
        require_slot(d, arr_len, 0)?;
        let format_version = d.u8()?;
        let mut budget = MAX_SKIP_ITEMS;
        Self::decode_after_version(d, arr_len, format_version, &mut budget)
    }
}

/// CBOR-encode a sign request.
pub fn encode_sign_request(req: &SignRequest) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    minicbor::encode(req, &mut buf).map_err(|_| Error::Encode)?;
    Ok(buf)
}

/// Largest CBOR package accepted by [`decode_sign_request`].
///
/// Decoding untrusted CBOR amplifies: skipping over an unexpected nested
/// structure allocates per item, so peak heap is a multiple of the input. This is
/// the backstop that keeps that multiple finite — nothing more.
///
/// **This, not [`MAX_INPUTS`], is the binding limit when inputs share a funding
/// transaction.** [`InputMeta::prev_tx_prefix`] is per-input and nothing
/// deduplicates it, so N inputs spending N outputs of the *same* transaction
/// carry N copies of it. Measured at format version 3:
///
/// ```text
/// funder shape              inputs   package
/// 2 outputs (127 B)           1000   204 KiB   ok
/// 1000 outputs (36 KiB)          5   176 KiB   ok
/// 1000 outputs (36 KiB)         15   529 KiB   refused
/// 250 outputs (9 KiB)          100   892 KiB   refused
/// ```
///
/// So a consolidation of coins from one large payout — a mining-pool transaction
/// with hundreds of outputs, exactly the case that most wants consolidating —
/// tops out around 14 inputs, not `MAX_INPUTS`. It fails closed, with
/// `InvalidRequest("package too large")` rather than anything unsafe, but the
/// advertised capacity is unreachable for that shape and a companion has to split
/// the spend across packages. Deduplicating the funding transactions (a
/// package-level table each input indexes into) would fix it, and is a wire change
/// for a future format version.
///
/// A device with tight RAM should impose its own, much lower, limit before calling
/// [`decode_sign_request`] — neither QR transport nor a few hundred KB of heap can
/// handle a package anywhere near this size, and only the application knows its
/// real budget.
pub const MAX_PACKAGE_BYTES: usize = 512 * 1024;

const TOO_MANY_ITEMS_MSG: &str = "too many inputs or outputs";

/// Decode a CBOR array of `T` capped at `MAX` elements so a hostile package
/// inside [`MAX_PACKAGE_BYTES`] cannot expand into ~100k structs before
/// [`SignRequest::validate`] runs.
///
/// Allocates lazily (`Vec::new()`), so a definite header declaring a huge
/// count (or `MAX` items followed by EOF) does not pre-allocate on trust.
fn decode_vec_bounded<T, const MAX: usize>(
    d: &mut Decoder<'_>,
    budget: &mut usize,
    decode_item: fn(&mut Decoder<'_>, &mut usize) -> Result<T, minicbor::decode::Error>,
) -> Result<Vec<T>, minicbor::decode::Error> {
    let pos = d.position();
    let mut out = Vec::new();
    match d.array()? {
        Some(len) => {
            if len > MAX as u64 {
                return Err(minicbor::decode::Error::message(TOO_MANY_ITEMS_MSG).at(pos));
            }
            for _ in 0..len {
                out.push(decode_item(d, budget)?);
            }
        }
        None => {
            while d.datatype()? != CborType::Break {
                if out.len() >= MAX {
                    return Err(
                        minicbor::decode::Error::message(TOO_MANY_ITEMS_MSG).at(d.position())
                    );
                }
                out.push(decode_item(d, budget)?);
            }
            d.set_position(d.position() + 1);
        }
    }
    Ok(out)
}

/// Decode a sign request, enforcing the size, element-count, and format-version
/// gates.
///
/// Only [`FORMAT_VERSION`] is accepted. The version slot is checked immediately
/// after the leading array header so older (v1/v2) or future (v4+) packages
/// with different schemas report [`Error::UnsupportedVersion`] rather than an
/// opaque [`Error::Parse`].
///
/// [`MAX_INPUTS`] and [`MAX_OUTPUTS`] are enforced during CBOR decoding itself
/// (in addition to [`SignRequest::validate`]), and unknown trailing elements
/// inside struct arrays are skipped in O(1) stack with a fixed nesting and item
/// budget so deeply nested CBOR cannot amplify heap usage on a constrained
/// signer.
///
/// `bytes` must be exactly the package: a caller that hands over a fixed-size
/// or zero-padded scratch buffer rather than slicing to the length its transport
/// reported gets `InvalidRequest("trailing bytes after package")`.
pub fn decode_sign_request(bytes: &[u8]) -> Result<SignRequest, Error> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(Error::InvalidRequest("package too large"));
    }
    let mut d = Decoder::new(bytes);
    let arr_len = d.array().map_err(|_| Error::Parse)?;
    if !array_has_next(&mut d, arr_len, 0).map_err(|_| Error::Parse)? {
        return Err(Error::Parse);
    }
    let format_version = d.u8().map_err(|_| Error::Parse)?;
    if format_version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let mut budget = MAX_SKIP_ITEMS;
    let req = SignRequest::decode_after_version(&mut d, arr_len, format_version, &mut budget)
        .map_err(|e| {
            if e.is_message() && format!("{e}").contains(TOO_MANY_ITEMS_MSG) {
                Error::InvalidRequest(TOO_MANY_ITEMS_MSG)
            } else {
                Error::Parse
            }
        })?;
    if d.position() != bytes.len() {
        return Err(Error::InvalidRequest("trailing bytes after package"));
    }
    Ok(req)
}

/// A human-reviewable summary the UI shows before the user approves signing.
///
/// Holds nothing secret — addresses and amounts that are about to go on a screen
/// anyway — so it is `Debug`.
///
/// Deliberately not `#[non_exhaustive]`: every field is a property the device
/// signs and a human is meant to see, so code that destructures this should stop
/// compiling when a new one appears rather than quietly keep hiding it. The
/// price is a breaking change each time one is added, which is the trade taken.
///
/// Callers must branch on [`ReviewSummary::tx_kind`]: on a
/// [`TxKind::TicketPurchase`], output 0 (`OP_SSTX`, carrying `ticket_price`)
/// and the reward commitments live in [`ReviewSummary::ticket`] rather than
/// [`ReviewSummary::recipients`], and zero-value `OP_RETURN` memos on regular
/// transactions live in [`ReviewSummary::op_returns`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewSummary {
    /// `(address, amount)` for non-owned spendable outputs: external recipients
    /// on regular spends (excluding zero-value `OP_RETURN` memos, which live in
    /// [`Self::op_returns`]), and any positive-value unowned `OP_SSTXCHANGE`
    /// outputs on a ticket purchase (excluding the `OP_SSTX` voting output and
    /// reward commitments, which live in [`Self::ticket`]).
    pub recipients: Vec<(String, i64)>,
    /// (address, amount) for outputs the device re-derived as its own.
    pub change: Vec<(String, i64)>,
    /// Sum of all input amounts, in atoms.
    pub input_total: i64,
    /// Sum of all output amounts, in atoms.
    pub output_total: i64,
    /// `input_total - output_total`.
    pub fee: i64,
    /// [`SignRequest::lock_time`], verbatim; 0 — the ordinary case — means final
    /// on broadcast.
    ///
    /// Signed, unconstrained by [`SignRequest::validate`], and invisible in the
    /// amounts, yet it decides WHEN the transaction can be mined. dcrd reads it
    /// as a block height below `txscript.LockTimeThreshold` (5e8) and as a Unix
    /// timestamp at or above it. It only bites when
    /// [`ReviewSummary::has_nonfinal_sequence`] is also true, so a device should
    /// render the two together and warn on the combination.
    pub lock_time: u32,
    /// [`SignRequest::expiry`], verbatim; 0 = no expiry, the ordinary case.
    ///
    /// dcrd's `IsExpiredTx` makes the transaction invalid once the chain reaches
    /// this height — a send that quietly stops being broadcastable.
    pub expiry: u32,
    /// True when ANY input's sequence is below [`MAX_TX_IN_SEQUENCE`], which is
    /// the switch that arms [`ReviewSummary::lock_time`].
    ///
    /// A bool rather than the raw numbers on purpose: `validate` pins this
    /// package to transaction version 1, and dcrd enforces relative (BIP68-style)
    /// sequence locks only from version 2
    /// (`internal/blockchain/sequencelock.go`), so the individual values carry no
    /// other consensus meaning here and would be noise on a small screen.
    pub has_nonfinal_sequence: bool,
    /// Decred network the transaction targets.
    pub network: Network,
    /// BIP44 account index the transaction spends from.
    pub account: u32,
    /// Verified input `(address, value_in)` pairs, derived from each input's
    /// proven `prev_script`.
    pub inputs: Vec<(String, i64)>,
    /// Regular spend vs `SStx` ticket purchase.
    pub tx_kind: TxKind,
    /// Standard zero-value `OP_RETURN` data payloads on regular transactions.
    pub op_returns: Vec<Vec<u8>>,
    /// Decoded staking details when `tx_kind == TxKind::TicketPurchase`.
    pub ticket: Option<TicketPurchaseSummary>,
}
// NOTE: `flagged_mismatches` was removed with the address scan. It reported
// outputs the companion called change that the scan could not derive — a
// condition that no longer exists. An output is change only if a supplied path
// derives to its script, `validate` requires `is_change` to agree with that
// path's presence, and a path that fails to derive is a hard
// [`Error::ScriptMismatch`] rather than something to display. There is nothing
// left to warn about, so a device should drop the corresponding warning block
// instead of rendering a list that can never be non-empty.

/// Largest legal Decred amount (dcrd `dcrutil.MaxAmount`): 21M DCR in atoms.
/// Anything above this in a package is hostile or corrupt.
pub const MAX_ATOMS: i64 = 21_000_000 * crate::amount::ATOMS_PER_DCR;

/// Hard caps on package size. Far beyond anything a P2PKH send/receive wallet
/// builds, but low enough that a hostile package cannot make a small device
/// grind or allocate without bound.
pub const MAX_INPUTS: usize = 1_000;
/// See [`MAX_INPUTS`].
pub const MAX_OUTPUTS: usize = 1_000;

/// Sum amounts exactly in i128 (immune to i64 wrap-around from hostile
/// values), then report i64::MAX on overflow — callers compare totals, and a
/// saturated total can never masquerade as a valid balanced transaction once
/// per-amount MAX_ATOMS checks are in force.
fn total_atoms<'a>(vals: impl Iterator<Item = &'a i64>) -> i64 {
    let t: i128 = vals.map(|&v| v as i128).sum();
    t.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Slot in a branch-key cache. `validate` already restricts branches to these
/// two, so a request can never widen the cache.
fn branch_slot(branch: u32) -> Result<usize, Error> {
    match branch {
        BRANCH_EXTERNAL => Ok(0),
        BRANCH_INTERNAL => Ok(1),
        _ => Err(Error::InvalidRequest("unknown derivation branch")),
    }
}

/// Cap on cached leaf `(branch, index) -> hash160` entries inside
/// [`BranchPubCache`]. Keeps heap overhead bounded (<= 1.5 KiB) while
/// eliminating repeated EC scalar multiplications and `hash160` computations on
/// transactions that spend multiple UTXOs at the same address.
const LEAF_CACHE_CAP: usize = 64;

/// Caches the two pre-keyed branch derivers below a watch-only account key plus
/// a bounded leaf `hash160` table for repeated `(branch, index)` paths.
///
/// Deriving `branch/index` from the account key for every input and every change
/// output repeats the `account -> branch` step, HMAC key padding, and an unused
/// parent-fingerprint `hash160` every time. Holding those two pre-keyed branch
/// derivers turns the work for N unique addresses from 2N CKD steps into N+2
/// and skips per-child HMAC setup and fingerprint hashing.
struct BranchPubCache<'a> {
    secp: &'a Secp256k1<All>,
    account: &'a ExtPubKey,
    branches: [Option<PubBranchDeriver>; 2],
    leaves: Vec<(u32, [u8; 20])>,
}

impl<'a> BranchPubCache<'a> {
    fn new(secp: &'a Secp256k1<All>, account: &'a ExtPubKey) -> Self {
        BranchPubCache {
            secp,
            account,
            branches: [None, None],
            leaves: Vec::new(),
        }
    }

    fn branch_pubkey(&self, slot: usize) -> Option<&[u8; 33]> {
        self.branches[slot]
            .as_ref()
            .map(PubBranchDeriver::compressed_pubkey)
    }

    fn pubkey_at(&mut self, branch: u32, index: u32) -> Result<[u8; 33], Error> {
        let slot = branch_slot(branch)?;
        if self.branches[slot].is_none() {
            let branch_key = self.account.derive_child_no_fp(self.secp, branch)?;
            self.branches[slot] = Some(PubBranchDeriver::new(&branch_key));
        }
        let branch_deriver = self.branches[slot].as_ref().expect("just populated");
        branch_deriver.derive_pubkey(self.secp, index)
    }

    /// 20-byte `hash160` of the compressed pubkey at `branch/index`, memoized
    /// up to [`LEAF_CACHE_CAP`] unique paths.
    fn hash160_at(&mut self, branch: u32, index: u32) -> Result<[u8; 20], Error> {
        let slot = branch_slot(branch)?;
        if index >= crate::hd::HARDENED {
            return Err(Error::InvalidRequest("hardened address index"));
        }
        let key = ((slot as u32) << 31) | index;
        if let Ok(pos) = self.leaves.binary_search_by_key(&key, |&(k, _)| k) {
            return Ok(self.leaves[pos].1);
        }
        let h = hash160(&self.pubkey_at(branch, index)?);
        if self.leaves.len() < LEAF_CACHE_CAP {
            let pos = self.leaves.partition_point(|&(k, _)| k < key);
            self.leaves.insert(pos, (key, h));
        }
        Ok(h)
    }

    /// The P2PKH script the key at `branch/index` pays to.
    fn script_at(&mut self, branch: u32, index: u32) -> Result<[u8; 25], Error> {
        Ok(p2pkh_script(&self.hash160_at(branch, index)?))
    }

    /// The stake-tagged P2PKH script the key at `branch/index` pays to.
    fn stake_script_at(
        &mut self,
        tag: StakeTag,
        branch: u32,
        index: u32,
    ) -> Result<[u8; 26], Error> {
        Ok(stake_p2pkh_script(tag, &self.hash160_at(branch, index)?))
    }
}

/// Input-count threshold above which duplicate detection and funding-prefix
/// deduplication switch from a zero-allocation linear scan to sorting an index
/// vector (`Vec<usize>`).
const SORT_DEDUP_THRESHOLD: usize = 16;

impl SignRequest {
    /// Target network declared by the request (absent defaults to
    /// [`Network::Mainnet`] for format v3 compatibility).
    pub fn resolved_network(&self) -> Result<Network, Error> {
        match self.network {
            None => Ok(Network::Mainnet),
            Some(id) => Network::from_airgap_id(id)
                .ok_or(Error::InvalidRequest("unsupported Decred network")),
        }
    }

    /// Classify and structurally check whether this request is a regular
    /// transaction or an `SStx` ticket purchase.
    pub fn tx_kind(&self) -> Result<TxKind, Error> {
        let Some(first) = self.outputs.first() else {
            return Err(Error::InvalidRequest(
                "transaction has no inputs or outputs",
            ));
        };
        if first.pk_script.first().copied() == Some(OP_SSTX) {
            self.validate_sstx_structure()?;
            Ok(TxKind::TicketPurchase)
        } else {
            for o in &self.outputs {
                if o.pk_script
                    .first()
                    .and_then(|&b| StakeTag::from_opcode(b))
                    .is_some()
                {
                    return Err(Error::InvalidRequest(
                        "stake-tagged output is only valid in a ticket purchase",
                    ));
                }
            }
            Ok(TxKind::Regular)
        }
    }

    fn validate_sstx_structure(&self) -> Result<(), Error> {
        if self.inputs.is_empty() || self.inputs.len() > MAX_INPUTS_PER_SSTX {
            return Err(Error::InvalidRequest("invalid SStx input count"));
        }
        if self.outputs.len() != self.inputs.len() * 2 + 1 {
            return Err(Error::InvalidRequest(
                "SStx output count must equal 1 + 2 * inputs",
            ));
        }
        let voting = &self.outputs[0];
        if voting.value <= 0 {
            return Err(Error::InvalidRequest("ticket price must be positive"));
        }
        match parse_stake_script(&voting.pk_script) {
            Some((StakeTag::Sstx, kind, _)) => {
                if voting.is_change && kind != AddressKind::P2pkh {
                    return Err(Error::InvalidRequest(
                        "proven SStx voting output must be P2PKH",
                    ));
                }
            }
            _ => {
                return Err(Error::InvalidRequest(
                    "SStx output 0 must be an OP_SSTX P2PKH or P2SH script",
                ));
            }
        }

        let mut total_commit: i128 = 0;
        let mut total_change: i128 = 0;
        for pair_idx in 0..self.inputs.len() {
            let commit_out = &self.outputs[1 + pair_idx * 2];
            let change_out = &self.outputs[2 + pair_idx * 2];

            if commit_out.value != 0 {
                return Err(Error::InvalidRequest(
                    "SStx commitment output must carry zero value",
                ));
            }
            let commit = parse_sstx_commitment(&commit_out.pk_script)
                .ok_or(Error::InvalidRequest("malformed SStx commitment script"))?;
            if commit_out.is_change && commit.kind != AddressKind::P2pkh {
                return Err(Error::InvalidRequest(
                    "proven SStx commitment output must be P2PKH",
                ));
            }
            if commit.amount <= 0 || commit.amount > MAX_ATOMS {
                return Err(Error::InvalidRequest("SStx commitment amount out of range"));
            }

            match parse_stake_script(&change_out.pk_script) {
                Some((StakeTag::SstxChange, kind, _)) => {
                    if change_out.is_change && kind != AddressKind::P2pkh {
                        return Err(Error::InvalidRequest(
                            "proven SStx change output must be P2PKH",
                        ));
                    }
                }
                _ => {
                    return Err(Error::InvalidRequest(
                        "SStx change output must be an OP_SSTXCHANGE P2PKH or P2SH script",
                    ));
                }
            }

            let contrib = (self.inputs[pair_idx].value_in as i128) - (change_out.value as i128);
            if contrib <= 0 {
                return Err(Error::InvalidRequest(
                    "SStx change output must leave a positive input contribution",
                ));
            }
            if (commit.amount as i128) != contrib {
                return Err(Error::InvalidRequest(
                    "SStx commitment amount must equal input minus change",
                ));
            }
            total_commit += commit.amount as i128;
            total_change += change_out.value as i128;
        }

        let input_total: i128 = self.inputs.iter().map(|i| i.value_in as i128).sum();
        debug_assert_eq!(total_commit, input_total - total_change);
        if total_commit < (voting.value as i128) {
            return Err(Error::InvalidRequest(
                "SStx commitment total does not match ticket purchase amounts",
            ));
        }
        Ok(())
    }

    /// Sum of all input amounts, in atoms (saturating on hostile overflow).
    pub fn input_total(&self) -> i64 {
        total_atoms(self.inputs.iter().map(|i| &i.value_in))
    }

    /// Sum of all output amounts, in atoms (saturating on hostile overflow).
    pub fn output_total(&self) -> i64 {
        total_atoms(self.outputs.iter().map(|o| &o.value))
    }

    /// Verify every input's declared amount and script against the funding
    /// transaction supplied alongside it. This is the check that makes a fee
    /// figure trustworthy; see the module docs for why version 1 cannot have one.
    ///
    /// For each input: the funding transaction's prefix is parsed, its txid
    /// recomputed as `blake256` over those bytes (Decred's txid is a *single*
    /// BLAKE-256 over the prefix serialization, not a double hash of the whole
    /// transaction), and required to equal `prev_hash`. The referenced output must
    /// then exist and carry exactly the declared `value_in` and `prev_script`. A
    /// mismatch anywhere means the companion lied about what is being spent.
    ///
    /// Needs no key material, so a caller may run it before asking for a
    /// password.
    pub fn verify_prev_txs(&self) -> Result<(), Error> {
        if self.inputs.len() > SORT_DEDUP_THRESHOLD {
            let mut order: Vec<usize> = (0..self.inputs.len()).collect();
            order.sort_unstable_by(|&a, &b| {
                self.inputs[a]
                    .prev_hash
                    .cmp(&self.inputs[b].prev_hash)
                    .then_with(|| a.cmp(&b))
            });
            self.verify_prev_txs_with_order(Some(&order))
        } else {
            self.verify_prev_txs_with_order(None)
        }
    }

    /// Core implementation of [`Self::verify_prev_txs`].
    ///
    /// Processes inputs in their original order so error precedence is
    /// unchanged. When `order_by_hash` is `Some`, it must be a permutation of
    /// `0..self.inputs.len()` sorted by `(prev_hash, index)`, letting each
    /// input locate the earliest earlier input sharing its `prev_hash` in
    /// O(log n) time and O(n) `usize` memory instead of an O(n²) scan over a
    /// copied `(hash, slice)` vector. Because every earlier index already passed
    /// `sum256_public(prev_raw) == prev_hash`, byte-equality with that earlier
    /// prefix proves `raw` is already canonically validated and hashes to
    /// `prev_hash` without re-hashing or re-scanning past `prev_index`.
    fn verify_prev_txs_with_order(&self, order_by_hash: Option<&[usize]>) -> Result<(), Error> {
        for (idx, meta) in self.inputs.iter().enumerate() {
            let raw = meta.prev_tx_prefix.as_ref().ok_or(Error::InvalidRequest(
                "format version 3 input without prev_tx_prefix",
            ))?;
            // Check whether an earlier input `first < idx` already verified
            // this byte-identical funding prefix (full canonical parse to EOF
            // and `sum256_public(raw) == prev_hash`).
            let already_verified = match order_by_hash {
                Some(order) => {
                    let pos = order.partition_point(|&k| self.inputs[k].prev_hash < meta.prev_hash);
                    let first = order[pos];
                    first < idx
                        && self.inputs[first].prev_tx_prefix.as_deref() == Some(raw.as_slice())
                }
                None => self.inputs[..idx].iter().any(|prev| {
                    prev.prev_hash == meta.prev_hash
                        && prev.prev_tx_prefix.as_deref() == Some(raw.as_slice())
                }),
            };
            let out = if already_verified {
                MsgTx::extract_prefix_output_verified(raw, meta.prev_index)
            } else {
                // `raw` IS serialize_prefix(funding), so hash it where it lies
                // instead of rebuilding it. extract_prefix_output enforces the
                // same canonical prefix rules as parse_prefix (NoWitness
                // ser_type, canonical varints, nothing trailing) without
                // allocating a MsgTx on the heap.
                let out = MsgTx::extract_prefix_output(raw, meta.prev_index);
                if out.is_ok() && sum256_public(raw) != meta.prev_hash {
                    return Err(Error::InvalidRequest(
                        "prev_tx_prefix does not hash to the declared prevout",
                    ));
                }
                out
            }
            .map_err(|_| Error::InvalidRequest("unparseable prev_tx_prefix"))?;
            let out = out.ok_or(Error::InvalidRequest(
                "prev_index past end of prev_tx_prefix",
            ))?;
            if out.version != 0 {
                return Err(Error::InvalidRequest(
                    "unsupported funding output script version",
                ));
            }
            if out.value != meta.value_in {
                return Err(Error::InvalidRequest(
                    "declared input amount does not match the funding output",
                ));
            }
            if out.pk_script != meta.prev_script.as_slice() {
                return Err(Error::InvalidRequest(
                    "declared input script does not match the funding output",
                ));
            }
        }
        Ok(())
    }

    /// Structural + economic sanity, needing no key material. REFUSES packages
    /// whose math cannot be honest: empty txs, oversized txs, out-of-range
    /// amounts, duplicate inputs (which inflate the apparent input total and
    /// understate the fee a reviewer sees), and outputs exceeding inputs
    /// (negative fee). The network would reject all of these too, but a signer
    /// must never even display them as if they were reviewable.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_inner().map(|_| ())
    }

    /// Shared validation returning the already-checked `(Network, TxKind,
    /// input_total, output_total)` so `review_owned`, `check_owned_inputs`, and
    /// `sign_request` do not re-run `resolved_network`, `tx_kind`,
    /// `validate_sstx_structure`, or amount sums.
    fn validate_inner(&self) -> Result<(Network, TxKind, i64, i64), Error> {
        // The version gate lives here as well as in decode_sign_request, because
        // a SignRequest can also be constructed directly or decoded by other
        // means, and the whole point of refusing version 1 is that the *sender*
        // must not get to choose the weaker path. A gate only one entry point
        // enforces is not a gate.
        if self.format_version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if self.inputs.is_empty() || self.outputs.is_empty() {
            return Err(Error::InvalidRequest(
                "transaction has no inputs or outputs",
            ));
        }
        if self.inputs.len() > MAX_INPUTS || self.outputs.len() > MAX_OUTPUTS {
            return Err(Error::InvalidRequest(TOO_MANY_ITEMS_MSG));
        }
        // Only version 1 transactions are standard on Decred, and DCP0008 caps
        // the version at 3 in consensus. Anything else assembles into a tx the
        // network will not mine, with nothing on screen to explain why.
        if self.tx_version != 1 {
            return Err(Error::InvalidRequest("unsupported transaction version"));
        }
        // `account_key` refuses this too, but only the signer reaches it. Here it
        // also stops the display path from showing an account number the signer
        // would never sign for.
        if self.account >= crate::hd::HARDENED {
            return Err(Error::InvalidRequest("hardened account number"));
        }
        let network = self.resolved_network()?;
        for i in &self.inputs {
            if i.value_in <= 0 {
                return Err(Error::InvalidRequest("non-positive input amount"));
            }
            if i.value_in > MAX_ATOMS {
                return Err(Error::InvalidRequest("input amount exceeds max supply"));
            }
            // These three were previously enforced only in check_owned_inputs and
            // in sign_request, leaving the display path free to derive and show an
            // address from a path this wallet never uses, and free to be driven
            // into a maxed-out ownership scan by a huge index. Enforcing them here
            // covers every entry point, since they all call validate() first.
            if i.branch != BRANCH_EXTERNAL && i.branch != BRANCH_INTERNAL {
                return Err(Error::InvalidRequest("unknown derivation branch"));
            }
            if i.index >= crate::hd::HARDENED {
                return Err(Error::InvalidRequest("hardened address index"));
            }
            match i.tree {
                0 => {
                    if p2pkh_hash160(&i.prev_script).is_none() {
                        return Err(Error::InvalidRequest(
                            "regular-tree input must spend a P2PKH output",
                        ));
                    }
                }
                1 => match parse_stake_script(&i.prev_script) {
                    Some((tag, AddressKind::P2pkh, _)) if tag.is_spendable_as_coin() => {}
                    Some((StakeTag::Sstx, _, _)) => {
                        return Err(Error::InvalidRequest(
                            "OP_SSTX inputs require a vote or revocation",
                        ));
                    }
                    _ => {
                        return Err(Error::InvalidRequest(
                            "stake-tree input must spend an OP_SSTXCHANGE, OP_SSGEN, or OP_SSRTX P2PKH output",
                        ));
                    }
                },
                _ => {
                    return Err(Error::InvalidRequest("unsupported transaction tree"));
                }
            }
            if i.prev_tx_prefix.is_none() {
                return Err(Error::InvalidRequest("input without prev_tx_prefix"));
            }
        }
        for o in &self.outputs {
            if o.value < 0 {
                return Err(Error::InvalidRequest("negative output amount"));
            }
            if o.value > MAX_ATOMS {
                return Err(Error::InvalidRequest("output amount exceeds max supply"));
            }
            // Every standard Decred script is version 0. A higher version is
            // consensus-invalid under DCP0008 (ErrScriptVersionTooHigh), but it is
            // copied verbatim into the signed tx and ignored by address
            // classification, so without this check the device happily signs a
            // transaction that can never confirm.
            if o.version != 0 {
                return Err(Error::InvalidRequest("unsupported output script version"));
            }
            if o.pk_script.len() > MAX_SCRIPT_BYTES {
                return Err(Error::InvalidRequest("output script exceeds size limit"));
            }
            // A change/owned output carries its path; an external output does not.
            // Requiring the two to agree is what lets an ownership disagreement be
            // a hard error instead of the inconclusive flag the old address scan
            // produced.
            if o.branch.is_some() != o.index.is_some() {
                return Err(Error::InvalidRequest(
                    "output branch and index must both be present or both absent",
                ));
            }
            if o.is_change && o.branch.is_none() {
                return Err(Error::InvalidRequest(
                    "change output must carry its derivation path",
                ));
            }
            if !o.is_change && o.branch.is_some() {
                return Err(Error::InvalidRequest(
                    "non-change output must not carry a derivation path",
                ));
            }
            if let (Some(branch), Some(index)) = (o.branch, o.index) {
                if branch != BRANCH_EXTERNAL && branch != BRANCH_INTERNAL {
                    return Err(Error::InvalidRequest("unknown output derivation branch"));
                }
                if index >= crate::hd::HARDENED {
                    return Err(Error::InvalidRequest("hardened output address index"));
                }
            }
        }
        // Exact i128 sums: hostile i64 values cannot wrap the totals (and the
        // per-amount caps above already bound each term).
        let input_total: i128 = self.inputs.iter().map(|i| i.value_in as i128).sum();
        let output_total: i128 = self.outputs.iter().map(|o| o.value as i128).sum();
        if input_total > MAX_ATOMS as i128 {
            return Err(Error::InvalidRequest("input total exceeds max supply"));
        }
        if input_total < output_total {
            return Err(Error::InvalidRequest(
                "outputs exceed inputs (negative fee)",
            ));
        }
        // Refuse an openly absurd fee. Now that prev_tx_prefix pins every input amount,
        // this operates on verified numbers rather than companion assertions, so it
        // is a real bound on what a mistaken or hostile companion can spend on
        // fees, not just a sanity check.
        let fee = input_total - output_total;
        if fee > FEE_ALWAYS_ALLOWED_ATOMS as i128
            && fee * MAX_FEE_FRACTION_DIVISOR as i128 > input_total
        {
            return Err(Error::InvalidRequest("fee is implausibly large"));
        }
        let tx_kind = self.tx_kind()?;
        // The same coin listed twice inflates the apparent input total and
        // understates the fee shown for review. Compare `(prev_hash, prev_index)`
        // without `tree` — a single Decred funding transaction belongs to one
        // tree, so listing the same outpoint under both tree 0 and tree 1 is
        // always a duplicate coin. Keep small transactions zero-allocation;
        // above SORT_DEDUP_THRESHOLD sort one index Vec in O(n log n) and reuse
        // it for verify_prev_txs deduplication.
        if self.inputs.len() > SORT_DEDUP_THRESHOLD {
            let mut order: Vec<usize> = (0..self.inputs.len()).collect();
            order.sort_unstable_by(|&a, &b| {
                let ia = &self.inputs[a];
                let ib = &self.inputs[b];
                ia.prev_hash
                    .cmp(&ib.prev_hash)
                    .then_with(|| ia.prev_index.cmp(&ib.prev_index))
            });
            for pair in order.windows(2) {
                let i = &self.inputs[pair[0]];
                let j = &self.inputs[pair[1]];
                if i.prev_hash == j.prev_hash && i.prev_index == j.prev_index {
                    return Err(Error::InvalidRequest("same coin listed twice"));
                }
            }
            // Re-sort the same index buffer by (prev_hash, original_index) so
            // verify_prev_txs_with_order stays O(n log n) without a second
            // allocation and preserves original input error order.
            order.sort_unstable_by(|&a, &b| {
                self.inputs[a]
                    .prev_hash
                    .cmp(&self.inputs[b].prev_hash)
                    .then_with(|| a.cmp(&b))
            });
            self.verify_prev_txs_with_order(Some(&order))?;
        } else {
            for (a, i) in self.inputs.iter().enumerate() {
                for j in &self.inputs[a + 1..] {
                    if i.prev_hash == j.prev_hash && i.prev_index == j.prev_index {
                        return Err(Error::InvalidRequest("same coin listed twice"));
                    }
                }
            }
            // Verify the amounts against the funding transactions, LAST so that
            // the cheap structural checks above reject a hostile package before
            // any parsing or hashing work.
            self.verify_prev_txs_with_order(None)?;
        }
        Ok((network, tx_kind, input_total as i64, output_total as i64))
    }

    /// Compare the optional [`SignRequest::account_fp`] against the account key
    /// actually supplied. `Ok(())` when it matches or when the package carries
    /// none.
    ///
    /// A diagnostic, never a security control — the fingerprint comes from the
    /// same untrusted companion as everything else. Its value is that "wrong
    /// wallet open" reports [`Error::AccountMismatch`] instead of surfacing as a
    /// late [`Error::ScriptMismatch`], which reads like tampering.
    pub fn check_account_fp(&self, account: &ExtPubKey) -> Result<(), Error> {
        match self.account_fp {
            Some(fp) if fp != account.fingerprint() => Err(Error::AccountMismatch),
            _ => Ok(()),
        }
    }

    /// Prove that every output claiming to be ours really is: derive the key at
    /// the path the companion supplied and require the output's script (or
    /// `SStx` commitment reward hash) to match that key.
    ///
    /// Shared by the review path and the signer so both enforce it identically.
    fn prove_change_outputs_with_cache(
        &self,
        tx_kind: TxKind,
        cache: &mut BranchPubCache<'_>,
    ) -> Result<(), Error> {
        match tx_kind {
            TxKind::Regular => {
                for o in &self.outputs {
                    if let (Some(branch), Some(index)) = (o.branch, o.index) {
                        if o.pk_script != cache.script_at(branch, index)? {
                            return Err(Error::ScriptMismatch);
                        }
                    }
                }
            }
            TxKind::TicketPurchase => {
                let voting = &self.outputs[0];
                if let (Some(branch), Some(index)) = (voting.branch, voting.index) {
                    if voting.pk_script != cache.stake_script_at(StakeTag::Sstx, branch, index)? {
                        return Err(Error::ScriptMismatch);
                    }
                }
                for pair_idx in 0..self.inputs.len() {
                    let commit_out = &self.outputs[1 + pair_idx * 2];
                    if let (Some(branch), Some(index)) = (commit_out.branch, commit_out.index) {
                        let commit = parse_sstx_commitment(&commit_out.pk_script)
                            .ok_or(Error::ScriptMismatch)?;
                        if commit.kind != AddressKind::P2pkh
                            || commit.hash != cache.hash160_at(branch, index)?
                        {
                            return Err(Error::ScriptMismatch);
                        }
                    }
                    let change_out = &self.outputs[2 + pair_idx * 2];
                    if let (Some(branch), Some(index)) = (change_out.branch, change_out.index) {
                        if change_out.pk_script
                            != cache.stake_script_at(StakeTag::SstxChange, branch, index)?
                        {
                            return Err(Error::ScriptMismatch);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Prove that every input spends a coin this wallet controls: the claimed
    /// `prev_script` must equal the P2PKH script (for `tree == 0`) or
    /// `OP_SSTXCHANGE` / `OP_SSGEN` / `OP_SSRTX` tagged P2PKH script (for
    /// `tree == 1`) of the key derived at `branch/index` below the account key.
    fn prove_owned_inputs_with_cache(&self, cache: &mut BranchPubCache<'_>) -> Result<(), Error> {
        for meta in &self.inputs {
            match meta.tree {
                0 => {
                    if meta.prev_script != cache.script_at(meta.branch, meta.index)? {
                        return Err(Error::ScriptMismatch);
                    }
                }
                1 => {
                    let (tag, kind, _) =
                        parse_stake_script(&meta.prev_script).ok_or(Error::ScriptMismatch)?;
                    if kind != AddressKind::P2pkh || !tag.is_spendable_as_coin() {
                        return Err(Error::ScriptMismatch);
                    }
                    if meta.prev_script != cache.stake_script_at(tag, meta.branch, meta.index)? {
                        return Err(Error::ScriptMismatch);
                    }
                }
                _ => return Err(Error::InvalidRequest("unsupported transaction tree")),
            }
        }
        Ok(())
    }

    /// Trustless review: an output counts as owned (`change`, or `*_is_own` on
    /// a [`TxKind::TicketPurchase`]) only when the device can PROVE it owns it
    /// by deriving the key at the path the companion supplied and requiring it
    /// to match the output's script or reward hash.
    ///
    /// Callers must switch on [`ReviewSummary::tx_kind`]: on regular spends,
    /// non-owned spendable outputs land in [`ReviewSummary::recipients`] and
    /// zero-value `OP_RETURN` payloads land in [`ReviewSummary::op_returns`];
    /// on ticket purchases, the `OP_SSTX` voting output and reward commitments
    /// live in [`ReviewSummary::ticket`] (with per-destination ownership flags),
    /// while any positive-value unowned `OP_SSTXCHANGE` output lands in
    /// [`ReviewSummary::recipients`].
    pub fn review_owned(
        &self,
        secp: &Secp256k1<All>,
        account: &ExtPubKey,
    ) -> Result<ReviewSummary, Error> {
        let (network, tx_kind, input_total, output_total) = self.validate_inner()?;
        check_account_key(account, network, self.account)?;
        self.check_account_fp(account)?;
        let mut cache = BranchPubCache::new(secp, account);
        self.prove_owned_inputs_with_cache(&mut cache)?;
        self.prove_change_outputs_with_cache(tx_kind, &mut cache)?;

        let display = |script: &[u8]| -> String {
            Address::from_script(script, network)
                .map(|a| a.encode())
                .unwrap_or_else(|| format_non_standard_script(script))
        };

        // Every input was just proven to match `cache.hash160_at(branch, index)`
        // as P2PKH (or stake-tagged P2PKH), so we can build its address directly
        // and memoize Base58Check encoding for repeated input addresses.
        let mut encoded_input_addrs: Vec<(u32, String)> = Vec::new();
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for inp in &self.inputs {
            let slot = branch_slot(inp.branch)?;
            let key = ((slot as u32) << 31) | inp.index;
            let addr = if let Ok(pos) = encoded_input_addrs.binary_search_by_key(&key, |&(k, _)| k)
            {
                encoded_input_addrs[pos].1.clone()
            } else {
                let h = cache.hash160_at(inp.branch, inp.index)?;
                let encoded = Address::p2pkh(h, network).encode();
                if encoded_input_addrs.len() < LEAF_CACHE_CAP {
                    let pos = encoded_input_addrs.partition_point(|&(k, _)| k < key);
                    encoded_input_addrs.insert(pos, (key, encoded.clone()));
                }
                encoded
            };
            inputs.push((addr, inp.value_in));
        }

        let mut recipients = Vec::new();
        let mut change = Vec::new();
        let mut op_returns = Vec::new();
        let mut ticket = None;

        match tx_kind {
            TxKind::Regular => {
                for o in &self.outputs {
                    if o.value == 0 && o.branch.is_none() {
                        if let Some(data) = parse_op_return_data(&o.pk_script) {
                            op_returns.push(data.to_vec());
                            continue;
                        }
                    }
                    let addr = display(&o.pk_script);
                    if o.branch.is_some() {
                        change.push((addr, o.value));
                    } else {
                        recipients.push((addr, o.value));
                    }
                }
            }
            TxKind::TicketPurchase => {
                let voting = &self.outputs[0];
                let (_, voting_kind, voting_hash) = parse_stake_script(&voting.pk_script)
                    .ok_or(Error::InvalidRequest("malformed SStx voting script"))?;
                let voting_address = Address {
                    network,
                    kind: voting_kind,
                    hash: voting_hash,
                }
                .encode();

                let mut commitments = Vec::with_capacity(self.inputs.len());
                for pair_idx in 0..self.inputs.len() {
                    let commit_out = &self.outputs[1 + pair_idx * 2];
                    let change_out = &self.outputs[2 + pair_idx * 2];
                    let c = parse_sstx_commitment(&commit_out.pk_script)
                        .ok_or(Error::InvalidRequest("malformed SStx commitment script"))?;
                    commitments.push(TicketCommitmentSummary {
                        reward_address: c.address(network).encode(),
                        reward_is_own: commit_out.branch.is_some(),
                        committed_amount: c.amount,
                        fee_limits: c.fee_limits,
                    });

                    let (_, chg_kind, chg_hash) = parse_stake_script(&change_out.pk_script)
                        .ok_or(Error::InvalidRequest("malformed SStx change script"))?;
                    let chg_addr = Address {
                        network,
                        kind: chg_kind,
                        hash: chg_hash,
                    }
                    .encode();
                    if change_out.branch.is_some() {
                        if change_out.value > 0 {
                            change.push((chg_addr, change_out.value));
                        }
                    } else if change_out.value > 0 {
                        recipients.push((chg_addr, change_out.value));
                    }
                }

                ticket = Some(TicketPurchaseSummary {
                    ticket_price: voting.value,
                    voting_address,
                    voting_is_own: voting.branch.is_some(),
                    commitments,
                });
            }
        }

        // validate_inner() bounds both totals by MAX_ATOMS and rejects
        // outputs > inputs, so this cannot overflow.
        Ok(ReviewSummary {
            recipients,
            change,
            input_total,
            output_total,
            fee: input_total - output_total,
            lock_time: self.lock_time,
            expiry: self.expiry,
            has_nonfinal_sequence: self.inputs.iter().any(|i| i.sequence != MAX_TX_IN_SEQUENCE),
            network,
            account: self.account,
            inputs,
            tx_kind,
            op_returns,
            ticket,
        })
    }

    /// Verify (without touching the seed) that every input spends a key this
    /// wallet owns and every claimed change/owned output belongs to this wallet.
    pub fn check_owned_inputs(
        &self,
        secp: &Secp256k1<All>,
        account: &ExtPubKey,
    ) -> Result<(), Error> {
        let (network, tx_kind, _, _) = self.validate_inner()?;
        check_account_key(account, network, self.account)?;
        self.check_account_fp(account)?;
        let mut cache = BranchPubCache::new(secp, account);
        self.prove_owned_inputs_with_cache(&mut cache)?;
        self.prove_change_outputs_with_cache(tx_kind, &mut cache)
    }
}

fn check_account_key(
    account: &ExtPubKey,
    req_network: Network,
    req_account: u32,
) -> Result<(), Error> {
    if req_network != account.network {
        return Err(Error::InvalidRequest(
            "request network does not match account key network",
        ));
    }
    if account.depth != 3 {
        return Err(Error::InvalidRequest(
            "expected a BIP44 account-level extended public key",
        ));
    }
    if account.child_number != (req_account | crate::hd::HARDENED) {
        return Err(Error::AccountMismatch);
    }
    Ok(())
}

fn check_master_key(master: &ExtPrivKey, req_network: Network) -> Result<(), Error> {
    if req_network != master.network {
        return Err(Error::InvalidRequest(
            "request network does not match master key network",
        ));
    }
    if master.depth != 0 || master.parent_fingerprint != [0u8; 4] || master.child_number != 0 {
        return Err(Error::InvalidRequest(
            "expected a BIP32 master extended private key (depth 0)",
        ));
    }
    Ok(())
}

fn format_non_standard_script(script: &[u8]) -> String {
    const PREFIX: &str = "<non-standard script: ";
    const SUFFIX: &str = ">";
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(PREFIX.len() + script.len() * 2 + SUFFIX.len());
    out.push_str(PREFIX);
    for &b in script {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out.push_str(SUFFIX);
    out
}

/// End-to-end: turn a decoded [`SignRequest`] into a broadcast-ready Decred
/// tx, given the BIP32 master key.
///
/// For every input the device **re-derives** the owning key, recomputes its
/// P2PKH (or mature stake-tagged P2PKH) script, and refuses to sign if it does
/// not match `prev_script` — so the companion cannot trick the device into
/// signing with the wrong key.
///
/// Takes an already-derived depth-0 master [`ExtPrivKey`] rather than raw
/// entropy, so the application keeps ONE place that touches the seed. Every
/// derived intermediate is scrubbed on drop.
pub fn sign_request(
    secp: &Secp256k1<All>,
    master: &ExtPrivKey,
    req: &SignRequest,
) -> Result<Vec<u8>, Error> {
    // The signer re-validates on its own: it must refuse dishonest math even
    // if a caller skipped the review step.
    let (network, tx_kind, _, _) = req.validate_inner()?;
    check_master_key(master, network)?;
    let account = master.account_key_no_fp(secp, req.account)?;
    let account_pub = account.neuter(secp);
    let account_pub_bytes = account_pub.compressed_pubkey();
    req.check_account_fp(&account_pub)?;

    // Re-prove change/owned outputs in a tight inner scope so `BranchPubCache`
    // and its two `HmacSha512` states (~1 KiB) are dropped before `branch_keys`
    // and the ECDSA signing loop enter the stack, keeping only the at-most-two
    // 33-byte branch pubkeys needed below.
    let cached_branch_pubs: [Option<[u8; 33]>; 2] = {
        let mut pub_cache = BranchPubCache::new(secp, &account_pub);
        req.prove_change_outputs_with_cache(tx_kind, &mut pub_cache)?;
        [
            pub_cache.branch_pubkey(0).copied(),
            pub_cache.branch_pubkey(1).copied(),
        ]
    };

    // Pre-size a single broadcast buffer directly from `req` without building
    // an intermediate `MsgTx`, cloning output scripts, or heap-allocating per-
    // input signature scripts.
    let n_in = req.inputs.len();
    let n_out = req.outputs.len();
    let prefix_body_size = varint_size(n_in as u64)
        + n_in * 41
        + varint_size(n_out as u64)
        + req
            .outputs
            .iter()
            .map(|o| 8 + 2 + varint_size(o.pk_script.len() as u64) + o.pk_script.len())
            .sum::<usize>()
        + 8;
    let witness_max_size = varint_size(n_in as u64)
        + n_in
            * (8 + 4 + 4 + varint_size(MAX_P2PKH_SIG_SCRIPT_LEN as u64) + MAX_P2PKH_SIG_SCRIPT_LEN);

    let mut out = Vec::with_capacity(4 + prefix_body_size + witness_max_size);

    // Emit the NoWitness header first so `out[..]` IS `serialize_prefix(tx)`,
    // hash it in place for `prefix_hash`, then switch the header word to
    // `SER_FULL` before appending the witness section.
    let prefix_ver = (req.tx_version as u32) | ((SER_NO_WITNESS as u32) << 16);
    out.extend_from_slice(&prefix_ver.to_le_bytes());
    put_varint(&mut out, n_in as u64);
    for i in &req.inputs {
        out.extend_from_slice(&i.prev_hash);
        out.extend_from_slice(&i.prev_index.to_le_bytes());
        out.push(i.tree);
        out.extend_from_slice(&i.sequence.to_le_bytes());
    }
    put_varint(&mut out, n_out as u64);
    for o in &req.outputs {
        out.extend_from_slice(&(o.value as u64).to_le_bytes());
        out.extend_from_slice(&o.version.to_le_bytes());
        put_varint(&mut out, o.pk_script.len() as u64);
        out.extend_from_slice(&o.pk_script);
    }
    out.extend_from_slice(&req.lock_time.to_le_bytes());
    out.extend_from_slice(&req.expiry.to_le_bytes());

    let prefix_hash = sum256_public(&out);
    let full_ver = (req.tx_version as u32) | ((SER_FULL as u32) << 16);
    out[0..4].copy_from_slice(&full_ver.to_le_bytes());

    put_varint(&mut out, n_in as u64);
    let mut branch_keys: [Option<PrivBranchDeriver>; 2] = [None, None];
    let mut sighash_cursor = WitnessSighashCursor::new(req.tx_version, n_in);

    for (idx, meta) in req.inputs.iter().enumerate() {
        let slot = branch_slot(meta.branch)?;
        if meta.index >= crate::hd::HARDENED {
            return Err(Error::InvalidRequest("hardened address index"));
        }
        if meta.tree > 1 {
            return Err(Error::InvalidRequest("unsupported transaction tree"));
        }
        if branch_keys[slot].is_none() {
            let branch_key = account.derive_child_no_fp_with_cached_pub(
                secp,
                meta.branch,
                &account_pub_bytes,
            )?;
            let branch_pub = match cached_branch_pubs[slot] {
                Some(pk) => pk,
                None => branch_key.compressed_pubkey(secp),
            };
            debug_assert_eq!(branch_pub, branch_key.compressed_pubkey(secp));
            branch_keys[slot] = Some(PrivBranchDeriver::new(branch_key, &branch_pub));
        }
        let deriver = branch_keys[slot].as_ref().expect("just populated");
        let key = deriver.derive_secret(meta.index)?;
        let compressed_pubkey =
            verify_secret_matches_script(secp, key.as_secret(), meta.tree, &meta.prev_script)?;
        let sighash = sighash_cursor.sighash_next(idx, &meta.prev_script, &prefix_hash)?;
        let sig_script = sign_sighash_to_buf(secp, sighash, key.as_secret(), &compressed_pubkey);

        out.extend_from_slice(&(meta.value_in as u64).to_le_bytes());
        out.extend_from_slice(&NULL_BLOCK_HEIGHT.to_le_bytes());
        out.extend_from_slice(&NULL_BLOCK_INDEX.to_le_bytes());
        put_varint(&mut out, sig_script.as_slice().len() as u64);
        out.extend_from_slice(sig_script.as_slice());
    }

    Ok(out)
}

/// Air-gapped Decred message-signing request package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSignRequest {
    /// Package format version; must equal [`MESSAGE_FORMAT_VERSION`].
    pub format_version: u8,
    /// Wire network ID (`0` = mainnet, `1` = testnet3, `2` = simnet, `3` = regnet).
    pub network: u8,
    /// BIP44 account index (non-hardened).
    pub account: u32,
    /// Branch below account (`0` external, `1` internal).
    pub branch: u32,
    /// Address index below branch (non-hardened).
    pub index: u32,
    /// Raw message bytes to sign.
    pub message: Vec<u8>,
    /// Optional 4-byte fingerprint of the account pubkey for early wrong-wallet detection.
    pub account_fp: Option<[u8; 4]>,
}

impl MessageSignRequest {
    fn decode_after_version(
        d: &mut Decoder<'_>,
        arr_len: Option<u64>,
        format_version: u8,
        budget: &mut usize,
    ) -> Result<Self, minicbor::decode::Error> {
        require_slot(d, arr_len, 1)?;
        let network = d.u8()?;
        require_slot(d, arr_len, 2)?;
        let account = d.u32()?;
        require_slot(d, arr_len, 3)?;
        let branch = d.u32()?;
        require_slot(d, arr_len, 4)?;
        let index = d.u32()?;
        require_slot(d, arr_len, 5)?;
        let message = d.bytes()?.to_vec();
        let account_fp = if array_has_next(d, arr_len, 6)? {
            let fp = decode_opt_fixed_bytes::<4>(d)?;
            skip_trailing_fields(d, arr_len, 7, budget)?;
            fp
        } else {
            None
        };
        Ok(MessageSignRequest {
            format_version,
            network,
            account,
            branch,
            index,
            message,
            account_fp,
        })
    }
}

impl<C> Encode<C> for MessageSignRequest {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let len = if self.account_fp.is_some() { 7 } else { 6 };
        e.array(len)?;
        e.u8(self.format_version)?;
        e.u8(self.network)?;
        e.u32(self.account)?;
        e.u32(self.branch)?;
        e.u32(self.index)?;
        e.bytes(&self.message)?;
        if let Some(ref fp) = self.account_fp {
            e.bytes(fp)?;
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for MessageSignRequest {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        let arr_len = d.array()?;
        require_slot(d, arr_len, 0)?;
        let format_version = d.u8()?;
        let mut budget = MAX_SKIP_ITEMS;
        Self::decode_after_version(d, arr_len, format_version, &mut budget)
    }
}

/// Review summary displayed before signing a Decred message on-device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageReviewSummary {
    /// Decred network the signing address belongs to.
    pub network: Network,
    /// BIP44 account index.
    pub account: u32,
    /// Branch (`0` external, `1` internal).
    pub branch: u32,
    /// Address index.
    pub index: u32,
    /// Derived P2PKH address (`Ds...` / `Ts...` / ...).
    pub address: String,
    /// Raw message bytes being signed.
    pub message: Vec<u8>,
}

/// CBOR-encode a [`MessageSignRequest`].
pub fn encode_message_sign_request(req: &MessageSignRequest) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    minicbor::encode(req, &mut buf).map_err(|_| Error::Encode)?;
    Ok(buf)
}

/// Decode and gate a [`MessageSignRequest`], refusing trailing bytes, unknown
/// format versions, bounded-skip violations, and oversized messages.
pub fn decode_message_sign_request(bytes: &[u8]) -> Result<MessageSignRequest, Error> {
    if bytes.len() > MAX_MESSAGE_BYTES + 256 {
        return Err(Error::InvalidRequest("message sign request too large"));
    }
    let mut d = Decoder::new(bytes);
    let arr_len = d.array().map_err(|_| Error::Parse)?;
    if !array_has_next(&mut d, arr_len, 0).map_err(|_| Error::Parse)? {
        return Err(Error::Parse);
    }
    let format_version = d.u8().map_err(|_| Error::Parse)?;
    if format_version != MESSAGE_FORMAT_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let mut budget = MAX_SKIP_ITEMS;
    let req =
        MessageSignRequest::decode_after_version(&mut d, arr_len, format_version, &mut budget)
            .map_err(|_| Error::Parse)?;
    if d.position() != bytes.len() {
        return Err(Error::InvalidRequest("trailing bytes after package"));
    }
    req.validate()?;
    Ok(req)
}

impl MessageSignRequest {
    /// Target Decred network for this message-signing request.
    pub fn resolved_network(&self) -> Result<Network, Error> {
        Network::from_airgap_id(self.network)
            .ok_or(Error::InvalidRequest("unsupported Decred network"))
    }

    /// Validate structural invariants without touching key material.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != MESSAGE_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let _ = self.resolved_network()?;
        if self.account >= crate::hd::HARDENED {
            return Err(Error::InvalidRequest("hardened account number"));
        }
        if self.branch != BRANCH_EXTERNAL && self.branch != BRANCH_INTERNAL {
            return Err(Error::InvalidRequest("unknown derivation branch"));
        }
        if self.index >= crate::hd::HARDENED {
            return Err(Error::InvalidRequest("hardened address index"));
        }
        if self.message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::InvalidRequest("message exceeds size limit"));
        }
        Ok(())
    }

    /// Compare optional `account_fp` against `account`.
    pub fn check_account_fp(&self, account: &ExtPubKey) -> Result<(), Error> {
        match self.account_fp {
            Some(fp) if fp != account.fingerprint() => Err(Error::AccountMismatch),
            _ => Ok(()),
        }
    }

    /// Validate and derive the signing address for on-device review.
    pub fn review_owned(
        &self,
        secp: &Secp256k1<All>,
        account: &ExtPubKey,
    ) -> Result<MessageReviewSummary, Error> {
        self.validate()?;
        let network = self.resolved_network()?;
        check_account_key(account, network, self.account)?;
        self.check_account_fp(account)?;
        let pubkey = account.pubkey_at(secp, self.branch, self.index)?;
        let address = Address::from_pubkey(&pubkey, network).encode();
        Ok(MessageReviewSummary {
            network,
            account: self.account,
            branch: self.branch,
            index: self.index,
            address,
            message: self.message.clone(),
        })
    }
}

/// Sign a [`MessageSignRequest`] using the wallet's depth-0 BIP32 master key,
/// returning the 65-byte Decred compact recoverable ECDSA signature.
pub fn sign_message_request(
    secp: &Secp256k1<All>,
    master: &ExtPrivKey,
    req: &MessageSignRequest,
) -> Result<[u8; COMPACT_SIGNATURE_LEN], Error> {
    req.validate()?;
    let network = req.resolved_network()?;
    check_master_key(master, network)?;
    let account = master.account_key_no_fp(secp, req.account)?;
    let account_pub = account.neuter(secp);
    let account_pub_bytes = account_pub.compressed_pubkey();
    req.check_account_fp(&account_pub)?;
    let branch_key =
        account.derive_child_no_fp_with_cached_pub(secp, req.branch, &account_pub_bytes)?;
    let branch_pub = branch_key.compressed_pubkey(secp);
    let key = branch_key.derive_child_no_fp_with_cached_pub(secp, req.index, &branch_pub)?;
    Ok(sign_message(secp, &key.secret, &req.message))
}
