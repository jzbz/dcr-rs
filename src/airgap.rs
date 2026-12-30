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

use minicbor::{Decode, Encode};
use secp256k1::{All, Secp256k1};

use crate::address::{
    p2pkh_script, parse_op_return_data, parse_sstx_commitment, parse_stake_script,
    stake_p2pkh_script, Address, AddressKind, StakeTag, OP_SSTX,
};
use crate::blake256::sum256;
use crate::hashing::hash160;
use crate::hd::{
    ExtPrivKey, ExtPubKey, PrivBranchDeriver, PubBranchDeriver, BRANCH_EXTERNAL, BRANCH_INTERNAL,
};
use crate::message::{sign_message, COMPACT_SIGNATURE_LEN};
use crate::network::Network;
use crate::sighash::prefix_hash_all;
use crate::sign::{sign_p2pkh_input_cached, sign_stake_p2pkh_input_cached};
use crate::tx::{
    MsgTx, OutPoint, TxIn, TxOut, MAX_TX_IN_SEQUENCE, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX,
};
use crate::Error;

/// Version of the CBOR package layout. This is the ONLY version accepted; see
/// the module docs for why accepting version 1 would reopen the amount attack.
pub const FORMAT_VERSION: u8 = 3;

/// Version of the CBOR message-signing package layout.
pub const MESSAGE_FORMAT_VERSION: u8 = 1;

/// Maximum plaintext/binary message length accepted by [`decode_message_sign_request`].
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

/// Maximum inputs allowed in a Decred `SStx` ticket purchase transaction (`dcrd` `MaxInputsPerSStx`).
pub const MAX_INPUTS_PER_SSTX: usize = 64;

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketCommitmentSummary {
    /// Reward payout address encoded for the transaction's network.
    pub reward_address: String,
    /// Committed contribution amount in atoms (P2SH flag bit cleared).
    pub committed_amount: i64,
    /// Raw encoded vote/revocation fee limits word from the commitment script.
    pub fee_limits: u16,
}

/// On-device review details for a Decred `SStx` ticket purchase transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketPurchaseSummary {
    /// Ticket price locked in output 0 (`OP_SSTX`), in atoms.
    pub ticket_price: i64,
    /// Address receiving voting rights (`OP_SSTX` output 0).
    pub voting_address: String,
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
#[derive(Clone, Debug, Encode, Decode)]
pub struct InputMeta {
    /// Prevout transaction hash (internal byte order).
    #[cbor(n(0), with = "minicbor::bytes")]
    pub prev_hash: [u8; 32],
    /// Prevout output index.
    #[n(1)]
    pub prev_index: u32,
    /// Prevout tree (0 = regular, 1 = mature stake-tree outputs such as
    /// `OP_SSTXCHANGE`, `OP_SSGEN`, or `OP_SSRTX`).
    #[n(2)]
    pub tree: u8,
    /// Input sequence number.
    #[n(3)]
    pub sequence: u32,
    /// Value of the output being spent, in atoms.
    #[n(4)]
    pub value_in: i64,
    /// Account-relative path suffix `[branch, index]`; the device prepends
    /// `m/44'/coin'/account'`.
    #[n(5)]
    pub branch: u32,
    /// Address index below the branch.
    #[n(6)]
    pub index: u32,
    /// Prevout pkScript. For our keys the device re-derives and verifies this
    /// equals `p2pkh(hash160(pubkey))` before trusting it.
    #[cbor(n(7), with = "minicbor::bytes")]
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
    /// omit it: minicbor omits a trailing `None`, and keeping the field optional
    /// lets a package that leaves it out fail in [`SignRequest::validate`] with a
    /// specific "input without prev_tx_prefix" error rather than an opaque CBOR
    /// decode failure. `validate` rejects `None` unconditionally.
    #[cbor(n(8), with = "minicbor::bytes")]
    pub prev_tx_prefix: Option<Vec<u8>>,
}

/// One output, for both the wire tx and on-device display.
#[derive(Clone, Debug, Encode, Decode)]
pub struct OutputMeta {
    /// Amount in atoms.
    #[n(0)]
    pub value: i64,
    /// Script version (0 for all standard scripts).
    #[n(1)]
    pub version: u16,
    /// The public key script.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub pk_script: Vec<u8>,
    /// True if this output is change back to our own wallet. Advisory on its own —
    /// the device proves ownership itself (see [`SignRequest::review_owned`]).
    ///
    /// Must agree with the presence of [`OutputMeta::branch`]: a change output
    /// carries its path, a recipient does not. A package where the two disagree is
    /// malformed and refused, which is what removes the old ambiguity between
    /// "provably not ours" and "not found inside the scan window".
    #[n(3)]
    pub is_change: bool,
    /// REQUIRED for change outputs (since format version 2), absent otherwise: the
    /// branch of the key that owns this output.
    ///
    /// Lets the device prove ownership with one derivation instead of scanning a
    /// window of addresses guessed from the input indices. That scan is what
    /// misclassified change beyond the window as an external recipient.
    #[n(4)]
    pub branch: Option<u32>,
    /// Address index below [`OutputMeta::branch`]. Present exactly when
    /// `branch` is.
    #[n(5)]
    pub index: Option<u32>,
}

/// The unsigned-transaction package a companion hands the signer.
#[derive(Clone, Debug, Encode, Decode)]
pub struct SignRequest {
    /// Package layout version; must equal [`FORMAT_VERSION`].
    #[n(0)]
    pub format_version: u8,
    /// Transaction version for the assembled tx.
    #[n(1)]
    pub tx_version: u16,
    /// BIP44 account the inputs belong to.
    #[n(2)]
    pub account: u32,
    /// Transaction lock time.
    #[n(3)]
    pub lock_time: u32,
    /// Transaction expiry height (0 = none).
    #[n(4)]
    pub expiry: u32,
    /// Inputs to sign.
    #[cbor(n(5), decode_with = "decode_inputs")]
    pub inputs: Vec<InputMeta>,
    /// Outputs of the transaction.
    #[cbor(n(6), decode_with = "decode_outputs")]
    pub outputs: Vec<OutputMeta>,
    /// OPTIONAL (added without a format bump, back at version 1; a package that
    /// omits it decodes with `None`): BIP32 fingerprint of the ACCOUNT key this
    /// request was built against (first 4 bytes of hash160 of the account's
    /// compressed pubkey). Lets a device detect "wrong wallet open" with a friendly
    /// message instead of a late [`Error::ScriptMismatch`]. Never required;
    /// never a security control — the prev_script re-derivation remains the
    /// fund protector.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
    /// OPTIONAL (additive slot 8, omitted for Mainnet so v3 Mainnet packages
    /// remain byte-identical): wire network ID (`0` = Mainnet, `1` = Testnet3,
    /// `2` = Simnet, `3` = Regnet). Absent means [`Network::Mainnet`].
    #[n(8)]
    pub network: Option<u8>,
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
fn decode_vec_bounded<'b, C, T, const MAX: usize>(
    d: &mut minicbor::Decoder<'b>,
    ctx: &mut C,
) -> Result<Vec<T>, minicbor::decode::Error>
where
    T: Decode<'b, C>,
{
    let pos = d.position();
    let mut out = Vec::new();
    match d.array()? {
        Some(len) => {
            if len > MAX as u64 {
                return Err(minicbor::decode::Error::message(TOO_MANY_ITEMS_MSG).at(pos));
            }
            for _ in 0..len {
                out.push(T::decode(d, ctx)?);
            }
        }
        None => {
            while d.datatype()? != minicbor::data::Type::Break {
                if out.len() >= MAX {
                    return Err(
                        minicbor::decode::Error::message(TOO_MANY_ITEMS_MSG).at(d.position())
                    );
                }
                out.push(T::decode(d, ctx)?);
            }
            d.skip()?;
        }
    }
    Ok(out)
}

fn decode_inputs<'b, C>(
    d: &mut minicbor::Decoder<'b>,
    ctx: &mut C,
) -> Result<Vec<InputMeta>, minicbor::decode::Error> {
    decode_vec_bounded::<C, InputMeta, MAX_INPUTS>(d, ctx)
}

fn decode_outputs<'b, C>(
    d: &mut minicbor::Decoder<'b>,
    ctx: &mut C,
) -> Result<Vec<OutputMeta>, minicbor::decode::Error> {
    decode_vec_bounded::<C, OutputMeta, MAX_OUTPUTS>(d, ctx)
}

/// Decode a sign request, enforcing the size, element-count, and format-version
/// gates.
///
/// Only [`FORMAT_VERSION`] is accepted. Version 1 packages are refused here
/// rather than downgraded to an unverified path, because the sender picks the
/// version and would otherwise choose the weaker one.
///
/// [`MAX_INPUTS`] and [`MAX_OUTPUTS`] are enforced during CBOR decoding itself
/// (in addition to [`SignRequest::validate`]), so a compact hostile payload
/// inside [`MAX_PACKAGE_BYTES`] cannot expand into tens of thousands of structs
/// on a constrained signer before validation runs.
///
/// `bytes` must be exactly the package: a caller that hands over a fixed-size
/// or zero-padded scratch buffer rather than slicing to the length its transport
/// reported gets `InvalidRequest("trailing bytes after package")`.
pub fn decode_sign_request(bytes: &[u8]) -> Result<SignRequest, Error> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(Error::InvalidRequest("package too large"));
    }
    // `minicbor::decode` is `Decoder::new(b).decode()`, which returns as soon as
    // the top-level item is complete and never compares its position to the
    // input length — so anything appended to a valid package decodes fine. That
    // is the same non-injectivity [`MsgTx::parse_full`] refuses, at the boundary
    // where it matters most: a device must not accept bytes it never looked at.
    //
    // This constrains only what FOLLOWS the top-level array. Unknown *elements*
    // inside it are still skipped, which is what lets a longer array from a
    // future encoder decode against this build — the additive-field forward
    // compatibility `account_fp` relies on.
    let mut d = minicbor::Decoder::new(bytes);
    let req: SignRequest = d.decode().map_err(|e| {
        if e.is_message() && format!("{e}").contains(TOO_MANY_ITEMS_MSG) {
            Error::InvalidRequest(TOO_MANY_ITEMS_MSG)
        } else {
            Error::Parse
        }
    })?;
    if d.position() != bytes.len() {
        return Err(Error::InvalidRequest("trailing bytes after package"));
    }
    if req.format_version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion);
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewSummary {
    /// (address, amount) for every output the device does NOT own.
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

/// Caches the two pre-keyed branch derivers below a watch-only account key.
///
/// Deriving `branch/index` from the account key for every input and every change
/// output repeats the `account -> branch` step, HMAC key padding, and an unused
/// parent-fingerprint `hash160` every time. Holding those two pre-keyed branch
/// derivers turns the work for N addresses from 2N CKD steps into N+2 and skips
/// per-child HMAC setup and fingerprint hashing.
struct BranchPubCache<'a> {
    secp: &'a Secp256k1<All>,
    account: &'a ExtPubKey,
    branches: [Option<PubBranchDeriver>; 2],
}

impl<'a> BranchPubCache<'a> {
    fn new(secp: &'a Secp256k1<All>, account: &'a ExtPubKey) -> Self {
        BranchPubCache {
            secp,
            account,
            branches: [None, None],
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

    /// The P2PKH script the key at `branch/index` pays to.
    fn script_at(&mut self, branch: u32, index: u32) -> Result<[u8; 25], Error> {
        Ok(p2pkh_script(&hash160(&self.pubkey_at(branch, index)?)))
    }

    /// The stake-tagged P2PKH script the key at `branch/index` pays to.
    fn stake_script_at(
        &mut self,
        tag: StakeTag,
        branch: u32,
        index: u32,
    ) -> Result<[u8; 26], Error> {
        Ok(stake_p2pkh_script(
            tag,
            &hash160(&self.pubkey_at(branch, index)?),
        ))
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
        if voting.is_change || voting.branch.is_some() {
            return Err(Error::InvalidRequest(
                "SStx voting output cannot be marked as change",
            ));
        }
        match parse_stake_script(&voting.pk_script) {
            Some((StakeTag::Sstx, _, _)) => {}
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
            if commit_out.is_change || commit_out.branch.is_some() {
                return Err(Error::InvalidRequest(
                    "SStx commitment output cannot be marked as change",
                ));
            }
            let commit = parse_sstx_commitment(&commit_out.pk_script)
                .ok_or(Error::InvalidRequest("malformed SStx commitment script"))?;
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
        if total_commit < (voting.value as i128) || total_commit > input_total - total_change {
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
    /// `sum256(prev_raw) == prev_hash`, byte-equality with that earlier prefix
    /// proves `raw` hashes to `prev_hash` without hashing it again.
    fn verify_prev_txs_with_order(&self, order_by_hash: Option<&[usize]>) -> Result<(), Error> {
        for (idx, meta) in self.inputs.iter().enumerate() {
            let raw = meta.prev_tx_prefix.as_ref().ok_or(Error::InvalidRequest(
                "format version 3 input without prev_tx_prefix",
            ))?;
            let out = MsgTx::extract_prefix_output(raw, meta.prev_index)
                .map_err(|_| Error::InvalidRequest("unparseable prev_tx_prefix"))?;
            // `raw` IS serialize_prefix(funding), so hash it where it lies
            // instead of rebuilding it. extract_prefix_output enforces the same
            // canonical prefix rules as parse_prefix (NoWitness ser_type,
            // canonical varints, nothing trailing) without allocating a MsgTx
            // on the heap. Loosening the parser later tightens this rather than
            // breaking it: a non-canonical prefix would simply stop matching
            // its declared txid.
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
            if !already_verified && sum256(raw) != meta.prev_hash {
                return Err(Error::InvalidRequest(
                    "prev_tx_prefix does not hash to the declared prevout",
                ));
            }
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
        let _ = self.resolved_network()?;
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
                0 => {}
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
            // A change output carries its path; a recipient does not. Requiring the
            // two to agree is what lets an ownership disagreement be a hard error
            // instead of the inconclusive flag the old address scan produced.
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
        let _ = self.tx_kind()?;
        // The same coin listed twice inflates the apparent input total and
        // understates the fee shown for review. Keep small transactions
        // zero-allocation; above SORT_DEDUP_THRESHOLD sort one index Vec in
        // O(n log n) and reuse it for verify_prev_txs deduplication.
        if self.inputs.len() > SORT_DEDUP_THRESHOLD {
            let mut order: Vec<usize> = (0..self.inputs.len()).collect();
            order.sort_unstable_by(|&a, &b| {
                let ia = &self.inputs[a];
                let ib = &self.inputs[b];
                ia.prev_hash
                    .cmp(&ib.prev_hash)
                    .then_with(|| ia.prev_index.cmp(&ib.prev_index))
                    .then_with(|| ia.tree.cmp(&ib.tree))
            });
            for pair in order.windows(2) {
                let i = &self.inputs[pair[0]];
                let j = &self.inputs[pair[1]];
                if i.prev_hash == j.prev_hash && i.prev_index == j.prev_index && i.tree == j.tree {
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
            self.verify_prev_txs_with_order(Some(&order))
        } else {
            for (a, i) in self.inputs.iter().enumerate() {
                for j in &self.inputs[a + 1..] {
                    if i.prev_hash == j.prev_hash
                        && i.prev_index == j.prev_index
                        && i.tree == j.tree
                    {
                        return Err(Error::InvalidRequest("same coin listed twice"));
                    }
                }
            }
            // Verify the amounts against the funding transactions, LAST so that
            // the cheap structural checks above reject a hostile package before
            // any parsing or hashing work.
            //
            // This lives inside validate() deliberately, rather than being left
            // for callers to remember. Every entry point — the display path,
            // the ownership check, and the signer — already calls validate()
            // first, so putting it here means none of them can present or sign
            // an unverified amount. A verification that callers must opt into
            // is one a caller will eventually skip, and the display path
            // skipping it would be just as damaging as the signer doing so: the
            // user would be approving numbers nobody checked.
            self.verify_prev_txs_with_order(None)
        }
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
    /// the path the companion supplied and require the output's script to be
    /// exactly that key's P2PKH script (or `OP_SSTXCHANGE`-tagged P2PKH script
    /// in a ticket purchase).
    ///
    /// Shared by the review path and the signer so both enforce it identically.
    fn prove_change_outputs_with_cache(
        &self,
        tx_kind: TxKind,
        cache: &mut BranchPubCache<'_>,
    ) -> Result<(), Error> {
        for o in &self.outputs {
            if let (Some(branch), Some(index)) = (o.branch, o.index) {
                let matches = match tx_kind {
                    TxKind::Regular => o.pk_script == cache.script_at(branch, index)?,
                    TxKind::TicketPurchase => {
                        o.pk_script == cache.stake_script_at(StakeTag::SstxChange, branch, index)?
                    }
                };
                if !matches {
                    return Err(Error::ScriptMismatch);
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

    /// Trustless review: an output counts as change only when the device can
    /// PROVE it owns it, by deriving the key at the path the companion supplied
    /// and requiring it to produce exactly this output's script. Everything else
    /// is an external recipient and lands in the headline amount.
    pub fn review_owned(
        &self,
        secp: &Secp256k1<All>,
        account: &ExtPubKey,
    ) -> Result<ReviewSummary, Error> {
        self.validate()?;
        let network = self.resolved_network()?;
        check_account_key(account, network, self.account)?;
        self.check_account_fp(account)?;
        let tx_kind = self.tx_kind()?;
        let mut cache = BranchPubCache::new(secp, account);
        self.prove_owned_inputs_with_cache(&mut cache)?;
        self.prove_change_outputs_with_cache(tx_kind, &mut cache)?;

        let display = |script: &[u8]| -> String {
            Address::from_script(script, network)
                .map(|a| a.encode())
                .unwrap_or_else(|| format!("<non-standard script: {}>", hex_lower(script)))
        };

        let inputs = self
            .inputs
            .iter()
            .map(|inp| {
                let addr = Address::from_script(&inp.prev_script, network)
                    .or_else(|| {
                        parse_stake_script(&inp.prev_script).map(|(_, kind, hash)| Address {
                            network,
                            kind,
                            hash,
                        })
                    })
                    .map(|a| a.encode())
                    .unwrap_or_else(|| {
                        format!("<non-standard script: {}>", hex_lower(&inp.prev_script))
                    });
                (addr, inp.value_in)
            })
            .collect();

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
                    commitments,
                });
            }
        }

        // validate() bounds both totals by MAX_ATOMS and rejects
        // outputs > inputs, so this cannot overflow.
        let input_total = self.input_total();
        let output_total = self.output_total();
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
    /// wallet owns and every claimed change output belongs to this wallet.
    pub fn check_owned_inputs(
        &self,
        secp: &Secp256k1<All>,
        account: &ExtPubKey,
    ) -> Result<(), Error> {
        self.validate()?;
        let network = self.resolved_network()?;
        check_account_key(account, network, self.account)?;
        self.check_account_fp(account)?;
        let tx_kind = self.tx_kind()?;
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// End-to-end: turn a decoded [`SignRequest`] into a broadcast-ready Decred
/// tx, given the BIP32 master key.
///
/// For every input the device **re-derives** the owning key, recomputes its
/// P2PKH script, and refuses to sign if it does not match `prev_script` — so
/// the companion cannot trick the device into signing with the wrong key.
///
/// Takes an already-derived master [`ExtPrivKey`] rather than raw entropy, so
/// the application keeps ONE place that touches the seed. Every derived
/// intermediate is scrubbed on drop.
pub fn sign_request(
    secp: &Secp256k1<All>,
    master: &ExtPrivKey,
    req: &SignRequest,
) -> Result<Vec<u8>, Error> {
    // The signer re-validates on its own: it must refuse dishonest math even
    // if a caller skipped the review step.
    req.validate()?;
    let network = req.resolved_network()?;
    if network != master.network {
        return Err(Error::InvalidRequest(
            "request network does not match master key network",
        ));
    }
    let tx_kind = req.tx_kind()?;
    let account = master.account_key_no_fp(secp, req.account)?;
    let account_pub = account.neuter(secp);
    let account_pub_bytes = account_pub.compressed_pubkey();
    req.check_account_fp(&account_pub)?;
    // Re-prove change ownership here too, retaining the branch cache so any
    // branch already derived for change reuses its compressed pubkey below.
    let mut pub_cache = BranchPubCache::new(secp, &account_pub);
    req.prove_change_outputs_with_cache(tx_kind, &mut pub_cache)?;

    // Assemble the unsigned tx (sigScripts empty for sighash computation).
    let mut tx = MsgTx {
        version: req.tx_version,
        tx_in: req
            .inputs
            .iter()
            .map(|i| TxIn {
                previous_outpoint: OutPoint {
                    hash: i.prev_hash,
                    index: i.prev_index,
                    tree: i.tree,
                },
                sequence: i.sequence,
                value_in: i.value_in,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: Vec::new(),
            })
            .collect(),
        tx_out: req
            .outputs
            .iter()
            .map(|o| TxOut {
                value: o.value,
                version: o.version,
                pk_script: o.pk_script.clone(),
            })
            .collect(),
        lock_time: req.lock_time,
        expiry: req.expiry,
    };

    let prefix_hash = prefix_hash_all(&tx);
    let mut branch_keys: [Option<PrivBranchDeriver>; 2] = [None, None];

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
            let branch_pub = match pub_cache.branch_pubkey(slot) {
                Some(pk) => *pk,
                None => branch_key.compressed_pubkey(secp),
            };
            debug_assert_eq!(branch_pub, branch_key.compressed_pubkey(secp));
            branch_keys[slot] = Some(PrivBranchDeriver::new(branch_key, &branch_pub));
        }
        let deriver = branch_keys[slot].as_ref().expect("just populated");
        let key = deriver.derive_secret(meta.index)?;
        let sig_script = if meta.tree == 0 {
            sign_p2pkh_input_cached(
                secp,
                &tx,
                idx,
                &meta.prev_script,
                key.as_secret(),
                &prefix_hash,
            )?
        } else {
            sign_stake_p2pkh_input_cached(
                secp,
                &tx,
                idx,
                &meta.prev_script,
                key.as_secret(),
                &prefix_hash,
            )?
        };
        tx.tx_in[idx].signature_script = sig_script;
    }

    Ok(tx.serialize_full())
}

/// Air-gapped Decred message-signing request package.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct MessageSignRequest {
    /// Package format version; must equal [`MESSAGE_FORMAT_VERSION`].
    #[n(0)]
    pub format_version: u8,
    /// Wire network ID (`0` = mainnet, `1` = testnet3, `2` = simnet, `3` = regnet).
    #[n(1)]
    pub network: u8,
    /// BIP44 account index (non-hardened).
    #[n(2)]
    pub account: u32,
    /// Branch below account (`0` external, `1` internal).
    #[n(3)]
    pub branch: u32,
    /// Address index below branch (non-hardened).
    #[n(4)]
    pub index: u32,
    /// Raw message bytes to sign.
    #[cbor(n(5), with = "minicbor::bytes")]
    pub message: Vec<u8>,
    /// Optional 4-byte fingerprint of the account pubkey for early wrong-wallet detection.
    #[cbor(n(6), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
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
/// format versions, and oversized messages.
pub fn decode_message_sign_request(bytes: &[u8]) -> Result<MessageSignRequest, Error> {
    if bytes.len() > MAX_MESSAGE_BYTES + 256 {
        return Err(Error::InvalidRequest("message sign request too large"));
    }
    let mut d = minicbor::Decoder::new(bytes);
    let req: MessageSignRequest = d.decode().map_err(|_| Error::Parse)?;
    if d.position() != bytes.len() {
        return Err(Error::InvalidRequest("trailing bytes after package"));
    }
    if req.format_version != MESSAGE_FORMAT_VERSION {
        return Err(Error::UnsupportedVersion);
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

/// Sign a [`MessageSignRequest`] using the wallet's BIP32 master key, returning
/// the 65-byte Decred compact recoverable ECDSA signature.
pub fn sign_message_request(
    secp: &Secp256k1<All>,
    master: &ExtPrivKey,
    req: &MessageSignRequest,
) -> Result<[u8; COMPACT_SIGNATURE_LEN], Error> {
    req.validate()?;
    let network = req.resolved_network()?;
    if network != master.network {
        return Err(Error::InvalidRequest(
            "request network does not match master key network",
        ));
    }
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
