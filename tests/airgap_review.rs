// SPDX-License-Identifier: ISC
//
//! Tests for the air-gap package and the trustless-review logic — the security
//! core of the format. Covers: CBOR round-trip + version gating, ownership
//! classification (change vs recipient vs mislabelled-change), pre-sign input
//! validation, end-to-end signing self-consistency, and the anti-tamper
//! prev_script tripwire.

#![cfg(all(feature = "airgap", feature = "mnemonic"))]

use dcr_rs::address::p2pkh_script;
use dcr_rs::airgap::{
    FORMAT_VERSION, InputMeta, OutputMeta, SignRequest, decode_sign_request, encode_sign_request,
    sign_request,
};
use dcr_rs::hashing::hash160;
use dcr_rs::hd::{BRANCH_EXTERNAL, BRANCH_INTERNAL, ExtPrivKey, ExtPubKey};
use dcr_rs::secp256k1::{Message, PublicKey, Secp256k1, ecdsa::Signature};
use dcr_rs::sighash::signature_hash_all;
use dcr_rs::tx::{MsgTx, OutPoint, TxIn, TxOut};
use dcr_rs::{Error, Network};

const ENTROPY_HEX: &str = "348360ae0a69b1883b0dfc060136108dfcabe9f4bf8af3e866b742fb53f1caa5";

fn master() -> ExtPrivKey {
    let entropy = hex::decode(ENTROPY_HEX).unwrap();
    ExtPrivKey::from_entropy(&entropy, "", Network::Mainnet).unwrap()
}

fn account_pub(secp: &Secp256k1<dcr_rs::secp256k1::All>, m: &ExtPrivKey) -> ExtPubKey {
    m.account_key(secp, 0).unwrap().neuter(secp)
}

/// A 25-byte P2PKH script that is NOT ours (arbitrary hash160).
fn foreign_script(tag: u8) -> Vec<u8> {
    p2pkh_script(&[tag; 20]).to_vec()
}

/// Build a funding transaction whose output 0 pays `value` to `script`, and
/// return `(txid, serialized)`.
///
/// Format version 3 requires every input to carry the PREFIX serialization of the
/// transaction that created its prevout, and the device recomputes the txid from
/// those bytes. So a fixture
/// can no longer use an arbitrary `prev_hash` like `[9u8; 32]` — the hash has to
/// belong to a real transaction that really does pay the declared amount to the
/// declared script. That is the whole point of the change.
fn funding_for(value: i64, script: &[u8]) -> ([u8; 32], Vec<u8>) {
    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: value,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: vec![TxOut {
            value,
            version: 0,
            pk_script: script.to_vec(),
        }],
        lock_time: 0,
        expiry: 0,
    };
    (tx.tx_hash(), tx.serialize_prefix())
}

/// A funding transaction with TWO outputs, both paying `script`, so a fixture can
/// legitimately spend index 0 and index 1 of the same transaction. Needed because
/// verification now checks that `prev_index` actually exists in `prev_tx_prefix`.
fn funding_two_outputs(value: i64, script: &[u8]) -> ([u8; 32], Vec<u8>) {
    let out = || TxOut {
        value,
        version: 0,
        pk_script: script.to_vec(),
    };
    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: value * 2,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: vec![out(), out()],
        lock_time: 0,
        expiry: 0,
    };
    (tx.tx_hash(), tx.serialize_prefix())
}

/// An external recipient output: no derivation path, so the device files it under
/// the headline amount.
fn recipient(value: i64, pk_script: Vec<u8>) -> OutputMeta {
    OutputMeta {
        value,
        version: 0,
        pk_script,
        is_change: false,
        branch: None,
        index: None,
    }
}

/// A change output, carrying the path that proves the device owns it.
fn change_at(value: i64, pk_script: Vec<u8>, branch: u32, index: u32) -> OutputMeta {
    OutputMeta {
        value,
        version: 0,
        pk_script,
        is_change: true,
        branch: Some(branch),
        index: Some(index),
    }
}

fn basic_request(prev_script: Vec<u8>, outputs: Vec<OutputMeta>) -> SignRequest {
    let value_in = 100_000;
    let (prev_hash, prev_prefix) = funding_for(value_in, &prev_script);
    SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: 0xffff_ffff,
            value_in,
            branch: 0,
            index: 0,
            prev_script,
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs,
        account_fp: None,
        network: None,
    }
}

#[test]
fn cbor_roundtrip_and_version_gate() {
    let req = basic_request(
        foreign_script(0xaa),
        vec![OutputMeta {
            value: 12000,
            version: 0,
            pk_script: foreign_script(0xbb),
            is_change: false,
            branch: None,
            index: None,
        }],
    );
    let bytes = encode_sign_request(&req).unwrap();
    let back = decode_sign_request(&bytes).unwrap();
    assert_eq!(back.inputs.len(), 1);
    assert_eq!(back.outputs[0].value, 12000);
    assert_eq!(back.inputs[0].value_in, 100_000);

    // A package declaring an unknown FORMAT_VERSION must be rejected.
    let mut bad = req;
    bad.format_version = FORMAT_VERSION + 1;
    let bad_bytes = encode_sign_request(&bad).unwrap();
    assert!(matches!(
        decode_sign_request(&bad_bytes),
        Err(Error::UnsupportedVersion)
    ));
}

/// Pins the exact CBOR layout of a format version 3 package.
///
/// The version 1 form of this test compared against bytes produced by the KeyOS
/// `decred-core` encoder, which made it a genuine cross-implementation interop
/// check. Versions 2 and 3 each changed the layout, and no KeyOS encoder speaks
/// either yet, so these bytes are generated by dcr-rs itself: a regression pin
/// against accidental layout drift, NOT proof of interop.
///
/// The byte-string headers are the point of version 3: `5820` (bytes(32)) for
/// prev_hash where version 2 emitted `9820` (array(32) of one-or-two-byte ints),
/// and `46`/`44` byte strings for the scripts.
///
/// MUST be regenerated from KeyOS `decred-core` once that side speaks version 3,
/// restoring the cross-check. Until then, treat agreement with KeyOS as unverified.
///
/// This request is shaped for layout coverage, not validity — `prev_tx_prefix` here
/// is a placeholder rather than a prefix hashing to `prev_hash`, since
/// `encode_sign_request` does no validation. Semantic checks live in the
/// verify/review tests.
#[test]
fn cbor_layout_pins_v3_encoding() {
    const GOLDEN_HEX: &str = "87030100001a00067932818958200707070707070707070707070707\
                              07070707070707070707070707070707070701001affffffff1a075b\
                              cd1500054676a914aa88ac44deadbeef81861a05f5e100004676a914\
                              bb88acf50107";
    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 424242,
        inputs: vec![InputMeta {
            prev_hash: [7u8; 32],
            prev_index: 1,
            tree: 0,
            sequence: 0xffff_ffff,
            value_in: 123_456_789,
            branch: 0,
            index: 5,
            prev_script: vec![0x76, 0xa9, 0x14, 0xaa, 0x88, 0xac],
            prev_tx_prefix: Some(vec![0xde, 0xad, 0xbe, 0xef]),
        }],
        outputs: vec![OutputMeta {
            value: 100_000_000,
            version: 0,
            pk_script: vec![0x76, 0xa9, 0x14, 0xbb, 0x88, 0xac],
            is_change: true,
            branch: Some(1),
            index: Some(7),
        }],
        account_fp: None,
        network: None,
    };
    let golden: String = GOLDEN_HEX.split_whitespace().collect();
    assert_eq!(hex::encode(encode_sign_request(&req).unwrap()), golden);

    let back = decode_sign_request(&hex::decode(golden).unwrap()).unwrap();
    assert_eq!(back.expiry, 424242);
    assert_eq!(back.inputs[0].index, 5);
    assert_eq!(
        back.inputs[0].prev_tx_prefix.as_deref(),
        Some(&[0xde, 0xad, 0xbe, 0xef][..])
    );
    assert!(back.outputs[0].is_change);
    assert_eq!(back.outputs[0].branch, Some(1));
    assert_eq!(back.outputs[0].index, Some(7));
}

/// THE test for the reason the funding-transaction check exists: an understated
/// amount must be
/// refused.
///
/// Decred's sighash does not commit to input amounts, and dcrd's mempool
/// substitutes the true value from the utxo set before computing the fee. So a
/// companion that declares a small `value_in` gets a small fee on screen and a
/// huge one on chain, with the difference paid to the miner. Under version 1 no
/// device-side check could see it, because every number came from the companion.
///
/// Here the funding transaction pays 100 DCR while the package claims 10.01 DCR —
/// exactly the scenario from the review — and verification must reject it.
#[test]
fn verify_prev_txs_refuses_understated_input_amount() {
    const TRUE_VALUE: i64 = 100 * 100_000_000; // 100 DCR
    const CLAIMED: i64 = 1_001_000_000; // 10.01 DCR

    let script = foreign_script(0x11);
    let (prev_hash, prev_prefix) = funding_for(TRUE_VALUE, &script);

    let mut req = basic_request(script, vec![recipient(1_000_000_000, foreign_script(0xcc))]);
    req.inputs[0].prev_hash = prev_hash;
    req.inputs[0].prev_tx_prefix = Some(prev_prefix);
    req.inputs[0].value_in = CLAIMED;

    // The declared fee looks tiny and plausible — precisely why version 1 could
    // not catch this. Every term the old checks saw is internally consistent.
    assert_eq!(req.input_total() - req.output_total(), 1_000_000);

    // Refused by verify_prev_txs directly...
    match req.verify_prev_txs() {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("amount"),
            "must reject on the amount mismatch: {msg}"
        ),
        other => panic!("understated value_in must be refused, got {other:?}"),
    }

    // ...and, critically, by validate() itself. Verification lives inside the gate
    // every entry point already calls, so the display path cannot show unverified
    // amounts and the signer cannot sign them, even if a caller forgets to ask.
    match req.validate() {
        Err(Error::InvalidRequest(msg)) => assert!(msg.contains("amount"), "got: {msg}"),
        other => panic!("validate must refuse an unverifiable amount, got {other:?}"),
    }

    // And therefore the signer refuses too, without needing its own check.
    assert!(matches!(
        sign_request(&Secp256k1::new(), &master(), &req),
        Err(Error::InvalidRequest(_))
    ));
}

/// The rest of the prev_tx_prefix tripwire: a funding transaction that does not hash to
/// the declared prevout, an index past its outputs, and a script that disagrees.
#[test]
fn verify_prev_txs_refuses_wrong_hash_index_and_script() {
    let script = foreign_script(0x11);
    let value = 100_000;

    // Wrong hash: real funding tx, but prev_hash points elsewhere.
    let (_, prev_prefix) = funding_for(value, &script);
    let mut req = basic_request(
        script.clone(),
        vec![recipient(99_000, foreign_script(0xcc))],
    );
    req.inputs[0].prev_hash = [0xab; 32];
    req.inputs[0].prev_tx_prefix = Some(prev_prefix.clone());
    assert!(
        matches!(req.verify_prev_txs(), Err(Error::InvalidRequest(m)) if m.contains("hash")),
        "prev_tx_prefix must hash to the declared prevout"
    );

    // Index past the end of the funding transaction's outputs.
    let (prev_hash, prev_prefix) = funding_for(value, &script);
    let mut req = basic_request(
        script.clone(),
        vec![recipient(99_000, foreign_script(0xcc))],
    );
    req.inputs[0].prev_hash = prev_hash;
    req.inputs[0].prev_tx_prefix = Some(prev_prefix);
    req.inputs[0].prev_index = 7;
    assert!(
        matches!(req.verify_prev_txs(), Err(Error::InvalidRequest(m)) if m.contains("prev_index")),
        "prev_index past the end must be refused"
    );

    // Script disagreement: funding tx pays a different script than claimed.
    let (prev_hash, prev_prefix) = funding_for(value, &foreign_script(0x22));
    let mut req = basic_request(script, vec![recipient(99_000, foreign_script(0xcc))]);
    req.inputs[0].prev_hash = prev_hash;
    req.inputs[0].prev_tx_prefix = Some(prev_prefix);
    assert!(
        matches!(req.verify_prev_txs(), Err(Error::InvalidRequest(m)) if m.contains("script")),
        "declared prev_script must match the funding output"
    );

    // Unparseable bytes are refused rather than panicking.
    let mut req = basic_request(
        foreign_script(0x11),
        vec![recipient(99_000, foreign_script(0xcc))],
    );
    req.inputs[0].prev_tx_prefix = Some(vec![0xde, 0xad]);
    assert!(matches!(
        req.verify_prev_txs(),
        Err(Error::InvalidRequest(_))
    ));
}

/// An honest package must pass verification end to end.
#[test]
fn verify_prev_txs_accepts_an_honest_package() {
    let script = foreign_script(0x11);
    let req = basic_request(script, vec![recipient(99_000, foreign_script(0xcc))]);
    req.validate().expect("valid");
    req.verify_prev_txs()
        .expect("honest package verifies against its funding transaction");
}

/// A change output carrying a path that really derives to it is classified as
/// change, and a genuine recipient is classified as a recipient.
///
/// Note the index used: 900, far beyond the +20 window the old address scan
/// derived from the highest *input* index (0). Under that scan this output was
/// misfiled as an external recipient AND simultaneously reported as evidence of a
/// hostile companion — against the user's own address. Proving one supplied path
/// makes the wallet's usage depth irrelevant, so this is the regression test for
/// that bug.
#[test]
fn review_owned_proves_change_at_any_index() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();

    let own = acct.address_key(&secp, BRANCH_INTERNAL, 900).unwrap();
    let own_script = p2pkh_script(&hash160(&own.compressed_pubkey(&secp))).to_vec();
    let input_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let input_script = p2pkh_script(&hash160(&input_key.compressed_pubkey(&secp))).to_vec();

    let mut req = basic_request(
        input_script,
        vec![
            change_at(1_000, own_script, BRANCH_INTERNAL, 900),
            recipient(5_000, foreign_script(0xcc)),
        ],
    );
    let value_in = 10_000;
    let (prev_hash, prev_prefix) = funding_for(value_in, &req.inputs[0].prev_script);
    req.inputs[0].value_in = value_in;
    req.inputs[0].prev_hash = prev_hash;
    req.inputs[0].prev_tx_prefix = Some(prev_prefix);

    req.validate().expect("well-formed v3 package");
    let summary = req.review_owned(&secp, &account_pub(&secp, &m)).unwrap();
    assert_eq!(
        summary.change.iter().map(|c| c.1).sum::<i64>(),
        1_000,
        "change at index 900 is proven, not guessed"
    );
    assert_eq!(summary.recipients.len(), 1);
    assert_eq!(summary.recipients[0].1, 5_000);
    assert_eq!(summary.fee, value_in - (1_000 + 5_000));
    assert!(summary.recipients.iter().all(|r| r.0.starts_with("Ds")));
}

/// Claiming a foreign output is change must be REFUSED, not merely flagged.
///
/// Two ways a companion can try it, both fatal:
///   * `is_change` set with no path — `validate` refuses, because version 3
///     requires the two to agree.
///   * a path supplied that does not derive to the output's script —
///     `review_owned` refuses with [`Error::ScriptMismatch`].
///
/// Under the old scan this was a soft `flagged_mismatches` entry the UI had to
/// render and the user had to heed. Now it cannot reach the screen at all.
#[test]
fn review_owned_refuses_mislabelled_change() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);
    let acct = m.account_key(&secp, 0).unwrap();
    let input_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let input_script = p2pkh_script(&hash160(&input_key.compressed_pubkey(&secp))).to_vec();

    // (a) is_change without a path.
    let mut claimed = OutputMeta {
        value: 2_000,
        version: 0,
        pk_script: foreign_script(0xdd),
        is_change: true,
        branch: None,
        index: None,
    };
    let req = basic_request(input_script.clone(), vec![claimed.clone()]);
    assert!(
        matches!(req.validate(), Err(Error::InvalidRequest(_))),
        "change output without a derivation path must be refused"
    );

    // (b) a path that derives to some other script.
    claimed.branch = Some(BRANCH_INTERNAL);
    claimed.index = Some(4);
    let req = basic_request(input_script, vec![claimed]);
    req.validate().expect("structurally well-formed");
    assert!(
        matches!(
            req.review_owned(&secp, &account),
            Err(Error::ScriptMismatch)
        ),
        "a path that does not derive to the output must be refused"
    );
}

#[test]
fn check_owned_inputs_accepts_our_own_and_rejects_tampering() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let account = account_pub(&secp, &m);

    let key0 = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let script0 = p2pkh_script(&hash160(&key0.compressed_pubkey(&secp))).to_vec();
    let outputs = vec![OutputMeta {
        value: 90_000,
        version: 0,
        pk_script: foreign_script(0xee),
        is_change: false,
        branch: None,
        index: None,
    }];

    // A well-formed request from a correct companion passes.
    let good = basic_request(script0.clone(), outputs.clone());
    good.check_owned_inputs(&secp, &account).unwrap();

    // prev_script not re-derivable from our key → tripwire.
    let evil = basic_request(foreign_script(0x11), outputs.clone());
    assert_eq!(
        evil.check_owned_inputs(&secp, &account),
        Err(Error::ScriptMismatch)
    );

    // Untagged script on tree == 1, unsupported tree >= 2, unknown branch, and
    // outputs exceeding inputs: all structurally invalid.
    let mut bad = basic_request(script0.clone(), outputs.clone());
    bad.inputs[0].tree = 1;
    assert_eq!(
        bad.check_owned_inputs(&secp, &account),
        Err(Error::InvalidRequest(
            "stake-tree input must spend an OP_SSTXCHANGE, OP_SSGEN, or OP_SSRTX P2PKH output"
        ))
    );

    let mut bad = basic_request(script0.clone(), outputs.clone());
    bad.inputs[0].tree = 2;
    assert_eq!(
        bad.check_owned_inputs(&secp, &account),
        Err(Error::InvalidRequest("unsupported transaction tree"))
    );

    let mut bad = basic_request(script0.clone(), outputs.clone());
    bad.inputs[0].branch = 2;
    assert_eq!(
        bad.check_owned_inputs(&secp, &account),
        Err(Error::InvalidRequest("unknown derivation branch"))
    );

    let mut bad = basic_request(script0, outputs);
    bad.outputs[0].value = 200_000; // exceeds the 100_000 input
    assert_eq!(
        bad.check_owned_inputs(&secp, &account),
        Err(Error::InvalidRequest(
            "outputs exceed inputs (negative fee)"
        ))
    );
}

#[test]
fn sign_request_is_self_consistent_and_low_s() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let key0 = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let pk0 = key0.compressed_pubkey(&secp);
    let script0 = p2pkh_script(&hash160(&pk0)).to_vec();

    let req = basic_request(
        script0.clone(),
        vec![OutputMeta {
            value: 90_000,
            version: 0,
            pk_script: foreign_script(0xee),
            is_change: false,
            branch: None,
            index: None,
        }],
    );

    let signed = sign_request(&secp, &m, &req).unwrap();
    let tx = MsgTx::parse_full(&signed).unwrap();

    // Extract sig + pubkey from the produced sigScript and verify it against the
    // sighash we recompute — proves sign and sighash agree end to end.
    let ss = &tx.tx_in[0].signature_script;
    let l1 = ss[0] as usize;
    let hashtype = ss[l1]; // last byte of the first push
    let der = &ss[1..l1];
    let l2 = ss[1 + l1] as usize;
    let pubkey = &ss[2 + l1..2 + l1 + l2];
    assert_eq!(hashtype, 0x01, "SigHashAll");
    assert_eq!(pubkey, &pk0[..], "signs with the re-derived key");

    let sighash = signature_hash_all(&tx, 0, &script0).unwrap();
    let mut sig = Signature::from_der(der).unwrap();
    let pk = PublicKey::from_slice(pubkey).unwrap();
    secp.verify_ecdsa(&Message::from_digest(sighash), &sig, &pk)
        .expect("self-produced signature verifies");

    // Already low-S, so normalizing is a no-op (consensus requires canonical S).
    let before = sig;
    sig.normalize_s();
    assert_eq!(before, sig, "signature is already low-S");
}

#[test]
fn check_owned_inputs_refuses_hostile_amounts() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);
    let key0 = m
        .account_key(&secp, 0)
        .unwrap()
        .address_key(&secp, BRANCH_EXTERNAL, 0)
        .unwrap();
    let script0 = p2pkh_script(&hash160(&key0.compressed_pubkey(&secp))).to_vec();
    let outputs = vec![OutputMeta {
        value: 90_000,
        version: 0,
        pk_script: foreign_script(0xee),
        is_change: false,
        branch: None,
        index: None,
    }];

    // Single input amount above max supply. Check the specific message: the
    // fixture's fee and prev_tx_prefix also fail, so a bare InvalidRequest(_)
    // would still pass with the MAX_ATOMS check deleted.
    let mut bad = basic_request(script0.clone(), outputs.clone());
    bad.inputs[0].value_in = dcr_rs::airgap::MAX_ATOMS + 1;
    match bad.check_owned_inputs(&secp, &account) {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("input amount exceeds max supply"),
            "must fail on the input MAX_ATOMS gate, not something else: {msg}"
        ),
        other => panic!("expected input MAX_ATOMS refusal, got {other:?}"),
    }

    // Single output amount above max supply.
    let mut bad = basic_request(script0.clone(), outputs.clone());
    bad.outputs[0].value = dcr_rs::airgap::MAX_ATOMS + 1;
    match bad.check_owned_inputs(&secp, &account) {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("output amount exceeds max supply"),
            "must fail on the output MAX_ATOMS gate, not something else: {msg}"
        ),
        other => panic!("expected output MAX_ATOMS refusal, got {other:?}"),
    }

    // Summed input total above max supply while every individual amount, the
    // fee (2 atoms), and the funding transaction are otherwise valid.
    let half_plus_one = dcr_rs::airgap::MAX_ATOMS / 2 + 1;
    let (prev_hash, prev_prefix) = funding_two_outputs(half_plus_one, &script0);
    let mut bad = basic_request(
        script0.clone(),
        vec![recipient(dcr_rs::airgap::MAX_ATOMS, foreign_script(0xee))],
    );
    bad.inputs[0].value_in = half_plus_one;
    bad.inputs[0].prev_hash = prev_hash;
    bad.inputs[0].prev_tx_prefix = Some(prev_prefix);
    let mut second = bad.inputs[0].clone();
    second.prev_index = 1;
    bad.inputs.push(second);
    match bad.check_owned_inputs(&secp, &account) {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("input total exceeds max supply"),
            "must fail on the input_total MAX_ATOMS gate, not something else: {msg}"
        ),
        other => panic!("expected input_total MAX_ATOMS refusal, got {other:?}"),
    }

    // Two i64::MAX outputs wrap a naive i64 sum to negative, which would
    // sneak past a wrapping fee check; the exact-sum comparison plus the
    // per-amount cap must both refuse.
    let mut bad = basic_request(script0, outputs);
    bad.outputs = alloc_two_huge_outputs();
    match bad.check_owned_inputs(&secp, &account) {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("output amount exceeds max supply"),
            "must fail on the output MAX_ATOMS gate, not something else: {msg}"
        ),
        other => panic!("expected huge-outputs refusal, got {other:?}"),
    }
    // The public totals saturate rather than wrapping negative.
    assert_eq!(bad.output_total(), i64::MAX);
}

fn alloc_two_huge_outputs() -> Vec<OutputMeta> {
    let huge = |tag| OutputMeta {
        value: i64::MAX,
        version: 0,
        pk_script: foreign_script(tag),
        is_change: false,
        branch: None,
        index: None,
    };
    vec![huge(0xaa), huge(0xbb)]
}

#[test]
fn sign_request_refuses_out_of_schema_paths() {
    let secp = Secp256k1::new();
    let m = master();
    let outputs = vec![OutputMeta {
        value: 90_000,
        version: 0,
        pk_script: foreign_script(0xee),
        is_change: false,
        branch: None,
        index: None,
    }];

    // Even without check_owned_inputs, the signer itself must refuse
    // non-wallet branches, hardened indices, untagged tree == 1 scripts, and
    // unsupported trees >= 2.
    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    req.inputs[0].branch = 2;
    assert_eq!(
        sign_request(&secp, &m, &req),
        Err(Error::InvalidRequest("unknown derivation branch"))
    );

    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    req.inputs[0].index = 0x8000_0000;
    assert_eq!(
        sign_request(&secp, &m, &req),
        Err(Error::InvalidRequest("hardened address index"))
    );

    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    req.inputs[0].tree = 1;
    assert_eq!(
        sign_request(&secp, &m, &req),
        Err(Error::InvalidRequest(
            "stake-tree input must spend an OP_SSTXCHANGE, OP_SSGEN, or OP_SSRTX P2PKH output"
        ))
    );

    let mut req = basic_request(foreign_script(0x11), outputs);
    req.inputs[0].tree = 2;
    assert_eq!(
        sign_request(&secp, &m, &req),
        Err(Error::InvalidRequest("unsupported transaction tree"))
    );
}

/// Wire fixtures lifted from the deployed KeyOS/Pulse interop: a 7-element
/// (pre-fingerprint) package must decode with `account_fp = None`, an
/// 8-element package must carry it, and encoding must stay byte-stable in
/// both directions (trailing `None` is trimmed, so old decoders keep working).
mod fp_compat {
    use super::*;

    /// The hardcoded version 1 fixtures this module used are gone: version 1 is
    /// refused outright now, so bytes declaring it can only ever assert
    /// `UnsupportedVersion`. That refusal is covered by
    /// [`refuses_version_one_packages`] below.
    ///
    /// What still matters here is the mechanism those fixtures exercised —
    /// minicbor omits trailing `None` fields, so a package without `account_fp`
    /// encodes one element shorter and must still decode. Version 2 leans on that
    /// same behaviour for `prev_tx_prefix`, `branch` and `index`, which is why it is worth
    /// pinning rather than assuming.
    fn with_fp(fp: Option<[u8; 4]>) -> SignRequest {
        let mut req = basic_request(
            foreign_script(0x11),
            vec![recipient(99_000, foreign_script(0xee))],
        );
        req.account_fp = fp;
        req
    }

    #[test]
    fn omitting_account_fp_shortens_the_array_and_still_decodes() {
        let without = encode_sign_request(&with_fp(None)).unwrap();
        let with = encode_sign_request(&with_fp(Some([1, 2, 3, 4]))).unwrap();

        // Trailing None is omitted entirely: 7 elements vs 8.
        assert_eq!(without[0], 0x87, "no fingerprint => 7-element array");
        assert_eq!(with[0], 0x88, "fingerprint present => 8-element array");

        assert_eq!(decode_sign_request(&without).unwrap().account_fp, None);
        assert_eq!(
            decode_sign_request(&with).unwrap().account_fp,
            Some([1, 2, 3, 4])
        );
    }

    #[test]
    fn both_forms_roundtrip_and_validate() {
        for fp in [None, Some([1u8, 2, 3, 4])] {
            let req = with_fp(fp);
            let bytes = encode_sign_request(&req).unwrap();
            let back = decode_sign_request(&bytes).unwrap();
            assert_eq!(back.account_fp, fp);
            back.validate().expect("fixture is economically valid");
            assert_eq!(
                hex::encode(encode_sign_request(&back).unwrap()),
                hex::encode(&bytes)
            );
        }
    }

    /// Version 1 must be refused, not silently downgraded to an unverified path.
    /// The sender picks the version, so accepting version 1 would let a hostile
    /// companion opt out of `prev_tx_prefix` verification entirely and reopen the
    /// amount-understatement attack.
    #[test]
    fn refuses_version_one_packages() {
        let mut req = with_fp(None);
        req.format_version = 1;
        let bytes = encode_sign_request(&req).unwrap();
        assert!(matches!(
            decode_sign_request(&bytes),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// A device must not accept bytes it never looked at. `minicbor::decode`
    /// stops at the end of the top-level item, so without the position check in
    /// `decode_sign_request` every case below decodes as if the suffix were not
    /// there.
    #[test]
    fn refuses_trailing_bytes_after_the_package() {
        let bytes = encode_sign_request(&with_fp(None)).unwrap();
        decode_sign_request(&bytes).expect("the unpadded package decodes");

        // A second CBOR item (a transport concatenation bug) and dead padding
        // (a caller passing its whole scratch buffer) are the two real shapes.
        for suffix in [&[0xf6u8][..], &[0x00, 0x00, 0x00][..]] {
            let mut padded = bytes.clone();
            padded.extend_from_slice(suffix);
            assert!(matches!(
                decode_sign_request(&padded),
                Err(Error::InvalidRequest("trailing bytes after package"))
            ));
        }

        // What the check must NOT break: an unknown element INSIDE the array
        // past the last known field (slot 8 = `network`) still decodes cleanly
        // when shallow and within the skip budget. Splice the 9-element array
        // (slots 0..=8) to 10 elements (`0x8a`) and append a small map `{1: 2}`
        // at unknown slot 9.
        let mut with_net = with_fp(Some([1, 2, 3, 4]));
        with_net.network = Some(0);
        let mut longer = encode_sign_request(&with_net).unwrap();
        assert_eq!(longer[0], 0x89);
        longer[0] = 0x8a;
        longer.extend_from_slice(&[0xa1, 0x01, 0x02]); // {1: 2}
        let decoded = decode_sign_request(&longer).unwrap();
        assert_eq!(decoded.account_fp, Some([1, 2, 3, 4]));
        assert_eq!(decoded.network, Some(0));
    }

    /// Deeply nested or wide unknown CBOR values inside an ignored trailing
    /// slot must be refused in O(1) stack rather than amplifying heap usage.
    #[test]
    fn refuses_deep_or_oversized_unknown_cbor_skip() {
        let mut with_net = with_fp(Some([1, 2, 3, 4]));
        with_net.network = Some(0);
        let base = encode_sign_request(&with_net).unwrap();
        assert_eq!(base[0], 0x89);

        // 16 nested indefinite arrays in unknown slot 9 -> exceeds MAX_SKIP_DEPTH.
        let mut deep = base.clone();
        deep[0] = 0x8a;
        deep.extend_from_slice(&[0x9f; 16]);
        deep.extend_from_slice(&[0xff; 16]);
        assert_eq!(decode_sign_request(&deep).unwrap_err(), Error::Parse);

        // 100 scalar elements inside an unknown array in slot 9 -> exceeds MAX_SKIP_ITEMS.
        let mut wide = base.clone();
        wide[0] = 0x8a;
        wide.extend_from_slice(&[0x98, 100]); // array(100)
        wide.extend_from_slice(&[0x01; 100]);
        assert_eq!(decode_sign_request(&wide).unwrap_err(), Error::Parse);

        // Unmatched/odd indefinite map `{1: <break>}` -> refused.
        let mut odd_map = base;
        odd_map[0] = 0x8a;
        odd_map.extend_from_slice(&[0xbf, 0x01, 0xff]);
        assert_eq!(decode_sign_request(&odd_map).unwrap_err(), Error::Parse);
    }

    /// Real incompatible-schema packages (v1/v2 using integer arrays for bytes,
    /// or a future v4 layout) must report `Error::UnsupportedVersion`, not an
    /// opaque `Error::Parse` from trying to decode their body with v3 rules.
    #[test]
    fn incompatible_version_schema_reports_unsupported_version() {
        // `[1, "v1-integer-array-body"]` and `[4, {0: "v4-table"}]`
        let v1_incompatible = [0x82, 0x01, 0x62, b'v', b'1'];
        assert_eq!(
            decode_sign_request(&v1_incompatible).unwrap_err(),
            Error::UnsupportedVersion
        );
        let v4_incompatible = [0x82, 0x04, 0xa1, 0x00, 0x62, b'v', b'4'];
        assert_eq!(
            decode_sign_request(&v4_incompatible).unwrap_err(),
            Error::UnsupportedVersion
        );
    }
}

#[test]
fn validate_refuses_duplicate_inputs_and_oversized_packages() {
    // Sized so that two 100_000 inputs leave a 1_000 fee. The absurd-fee ceiling
    // now rejects a package whose fee is a large share of its inputs, so a fixture
    // with an unrealistic fee would make these assertions pass for the wrong
    // reason — the duplicate-input check must be what fires, not the fee check.
    let outputs = vec![OutputMeta {
        value: 199_000,
        version: 0,
        pk_script: foreign_script(0xee),
        is_change: false,
        branch: None,
        index: None,
    }];

    // The same outpoint listed twice inflates the apparent input total and
    // understates the fee a reviewer sees — must refuse, and specifically for
    // that reason.
    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    let dup = req.inputs[0].clone();
    req.inputs.push(dup);
    match req.validate() {
        Err(Error::InvalidRequest(msg)) => {
            assert!(
                msg.contains("same coin"),
                "must fail on the duplicate, not something else: {msg}"
            )
        }
        other => panic!("expected duplicate-input refusal, got {other:?}"),
    }
    assert!(matches!(
        sign_request(&Secp256k1::new(), &master(), &req),
        Err(Error::InvalidRequest(_))
    ));

    // Same prevout hash but a different index is a legitimate spend of two
    // outputs of one funding tx. The funding transaction must genuinely have two
    // outputs now, since verification checks prev_index against it.
    let script = foreign_script(0x11);
    let (prev_hash, prev_prefix) = funding_two_outputs(100_000, &script);
    let mut req = basic_request(script, outputs.clone());
    req.inputs[0].prev_hash = prev_hash;
    req.inputs[0].prev_tx_prefix = Some(prev_prefix.clone());
    let mut second = req.inputs[0].clone();
    second.prev_index = 1;
    req.inputs.push(second);
    req.validate().expect("distinct outpoints are fine");

    // More inputs than MAX_INPUTS: refused before any derivation work. The
    // message is checked, not just the variant: this package is also far over
    // the fee ceiling and its prev_index values run past the funding tx, so a
    // bare `InvalidRequest(_)` would still pass with the size gate deleted.
    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    let template = req.inputs[0].clone();
    req.inputs = (0..=dcr_rs::airgap::MAX_INPUTS as u32)
        .map(|i| {
            let mut input = template.clone();
            input.prev_index = i; // keep outpoints distinct
            input
        })
        .collect();
    assert_too_many(req.validate());

    // More outputs than MAX_OUTPUTS, likewise.
    let mut req = basic_request(foreign_script(0x11), outputs.clone());
    req.outputs = vec![outputs[0].clone(); dcr_rs::airgap::MAX_OUTPUTS + 1];
    assert_too_many(req.validate());
}

fn assert_too_many(result: Result<(), Error>) {
    match result {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("too many inputs or outputs"),
            "must fail on the size gate, not something else: {msg}"
        ),
        other => panic!("expected size-gate refusal, got {other:?}"),
    }
}

/// `account_key` hardens the account number itself and refuses one already
/// carrying the bit; `validate` refuses it too, so the display path cannot show
/// an account the signer will not sign for.
#[test]
fn validate_rejects_hardened_account_number() {
    let outputs = vec![OutputMeta {
        value: 90_000,
        version: 0,
        pk_script: foreign_script(0xee),
        is_change: false,
        branch: None,
        index: None,
    }];
    let mut req = basic_request(foreign_script(0x11), outputs);
    req.validate().expect("account 0 is fine");
    req.account = dcr_rs::hd::HARDENED;
    match req.validate() {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("hardened account"),
            "must fail on the account number, not something else: {msg}"
        ),
        other => panic!("expected hardened-account refusal, got {other:?}"),
    }
    assert!(matches!(
        sign_request(&Secp256k1::new(), &master(), &req),
        Err(Error::InvalidRequest(_))
    ));
}

#[test]
fn sign_request_refuses_prev_script_mismatch() {
    let secp = Secp256k1::new();
    let m = master();

    // prev_script claims a different address than the key at branch/index owns:
    // the anti-tamper tripwire must fire instead of signing.
    let req = basic_request(
        foreign_script(0x11), // not the script for m/44'/42'/0'/0/0
        vec![OutputMeta {
            value: 90_000,
            version: 0,
            pk_script: foreign_script(0xee),
            is_change: false,
            branch: None,
            index: None,
        }],
    );

    assert_eq!(sign_request(&secp, &m, &req), Err(Error::ScriptMismatch));
}

// ---------------------------------------------------------------------------
// Regression tests for the review pass. Each of these failed before the fix
// named in its doc comment.
// ---------------------------------------------------------------------------

/// `review_owned` must validate its own input.
///
/// It was the only entry point that did not, relying on a doc comment telling
/// callers to run `validate` first — and it is the one path whose entire job is
/// putting amounts in front of a human. On an unvalidated package its
/// `input_total - output_total` overflowed: inputs saturating to `i64::MAX` and
/// outputs to `i64::MIN` panicked in debug and, worse, silently wrapped in
/// release, so the fee on screen was arbitrary.
#[test]
fn review_owned_validates_its_own_input() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);

    let saturating_input = |tag: u8| InputMeta {
        prev_hash: [tag; 32],
        prev_index: 0,
        tree: 0,
        sequence: 0,
        value_in: i64::MAX,
        branch: BRANCH_EXTERNAL,
        index: 0,
        prev_script: Vec::new(),
        prev_tx_prefix: None,
    };
    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![saturating_input(1), saturating_input(2)],
        outputs: vec![
            recipient(i64::MIN, foreign_script(0xaa)),
            recipient(i64::MIN, foreign_script(0xbb)),
        ],
        account_fp: None,
        network: None,
    };

    // Must be a clean refusal, not a panic and not a wrapped fee.
    assert!(
        matches!(
            req.review_owned(&secp, &account),
            Err(Error::InvalidRequest(_))
        ),
        "the display path must refuse a package whose math cannot be honest"
    );
}

/// `sign_request` must re-prove change ownership itself.
///
/// `validate` only checks that a change output *carries* a path in range, never
/// that the path derives to the script; that proof lived solely in
/// `review_owned`. So a caller that skipped the review step — which the signer
/// explicitly does not assume, hence its duplicated input checks — could be
/// walked into signing an attacker's address labelled as its own change.
#[test]
fn sign_request_reproves_change_ownership() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let input_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let input_script = p2pkh_script(&hash160(&input_key.compressed_pubkey(&secp))).to_vec();

    // An in-range path, but pointing at a script that is not ours.
    let req = basic_request(
        input_script,
        vec![change_at(90_000, foreign_script(0xcc), BRANCH_INTERNAL, 5)],
    );
    req.validate()
        .expect("structurally valid — validate cannot see the lie");
    assert_eq!(
        sign_request(&secp, &m, &req),
        Err(Error::ScriptMismatch),
        "the signer must not sign a foreign output labelled as change"
    );
}

/// The `FORMAT_VERSION` gate has to live in `validate`, not only in
/// `decode_sign_request`: a `SignRequest` can be built directly or decoded by
/// other means, and the whole reason version 1 is refused is that the *sender*
/// must not get to pick the weaker path.
#[test]
fn validate_enforces_the_format_version_gate() {
    let mut req = basic_request(
        foreign_script(0xaa),
        vec![recipient(90_000, foreign_script(0xbb))],
    );
    req.validate().expect("a FORMAT_VERSION package is fine");

    for bad in [0, 1, FORMAT_VERSION + 1] {
        req.format_version = bad;
        assert_eq!(
            req.validate(),
            Err(Error::UnsupportedVersion),
            "validate must refuse format version {bad}"
        );
    }
}

/// `account_fp`, when present, is compared against the account key actually
/// supplied. It is a diagnostic — the `prev_script` re-derivation is what
/// protects funds — but it turns "wrong wallet open" into a specific error
/// instead of a late `ScriptMismatch` that reads like tampering.
#[test]
fn account_fp_mismatch_is_reported_as_such() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);
    let acct = m.account_key(&secp, 0).unwrap();
    let input_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let input_script = p2pkh_script(&hash160(&input_key.compressed_pubkey(&secp))).to_vec();

    let mut req = basic_request(input_script, vec![recipient(90_000, foreign_script(0xbb))]);

    // Absent: no check, everything proceeds.
    assert_eq!(req.check_account_fp(&account), Ok(()));

    // Correct: accepted.
    req.account_fp = Some(account.fingerprint());
    assert_eq!(req.check_account_fp(&account), Ok(()));
    assert!(req.review_owned(&secp, &account).is_ok());

    // Wrong: a specific error, and the review path surfaces it.
    req.account_fp = Some([0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(req.check_account_fp(&account), Err(Error::AccountMismatch));
    assert!(matches!(
        req.review_owned(&secp, &account),
        Err(Error::AccountMismatch)
    ));
}

/// An oversized CBOR package is refused before minicbor allocates for it.
#[test]
fn decode_rejects_oversized_packages() {
    let huge = vec![0u8; dcr_rs::airgap::MAX_PACKAGE_BYTES + 1];
    assert!(matches!(
        decode_sign_request(&huge),
        Err(Error::InvalidRequest(_))
    ));
}

/// Byte-valued fields must encode as CBOR **byte strings**, not arrays of
/// integers.
///
/// This is the substance of format version 3, and it is worth asserting as a
/// property rather than leaving it to the opaque golden hex above. The obvious
/// way to ask minicbor for this — `#[b(..)]` — does not do it: `b` marks a field
/// as *borrowed* from the input and silently changes nothing for an owned type.
/// Only `#[cbor(n(..), with = "minicbor::bytes")]` works. A revert to either
/// `#[n(..)]` or `#[b(..)]` would still round-trip and still pass every other
/// test in this file, so the encoding is pinned directly.
#[test]
fn byte_fields_encode_as_cbor_byte_strings() {
    let script = p2pkh_script(&[0x9f; 20]).to_vec(); // 25 bytes, high bytes present
    let req = basic_request(script.clone(), vec![recipient(90_000, script)]);
    let bytes = encode_sign_request(&req).unwrap();

    // CBOR major type 2 (byte string), length 32 -> 0x58 0x20. Major type 4
    // (array), length 32 -> 0x98 0x20, which is what version 2 emitted.
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(
        has(&[0x58, 0x20]),
        "prev_hash must be a bytes(32) header (0x5820)"
    );
    assert!(
        !has(&[0x98, 0x20]),
        "an array(32) header (0x9820) means the byte-string encoding regressed"
    );
    // A 25-byte script is bytes(25) -> 0x58 0x19; as an array it would be 0x98 0x19.
    assert!(has(&[0x58, 0x19]), "scripts must be bytes(25) (0x5819)");
    assert!(!has(&[0x98, 0x19]), "scripts must not be array(25)");

    // And the whole thing still round-trips.
    let back = decode_sign_request(&bytes).unwrap();
    assert_eq!(back.inputs[0].prev_hash, req.inputs[0].prev_hash);
    assert_eq!(back.outputs[0].pk_script, req.outputs[0].pk_script);

    // Sanity: with high bytes throughout, the int-array form would be far larger.
    // 32 + 25 + 25 bytes of payload cost ~82 bytes as byte strings.
    assert!(
        bytes.len() < 350,
        "unexpectedly large encoding ({} bytes)",
        bytes.len()
    );
}

/// `prev_tx_prefix` must be a PREFIX serialization. A full (prefix+witness)
/// transaction — which is what format version 2 carried — is refused rather than
/// tolerated, so a companion that was not updated fails loudly instead of
/// shipping ~3.5x the bytes for no added verification.
#[test]
fn prev_tx_prefix_refuses_a_full_serialization() {
    let script = p2pkh_script(&[0x31; 20]).to_vec();
    let value = 100_000;

    // The same funding transaction, both ways.
    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: value,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: vec![TxOut {
            value,
            version: 0,
            pk_script: script.clone(),
        }],
        lock_time: 0,
        expiry: 0,
    };

    let mut req = basic_request(
        script.clone(),
        vec![recipient(90_000, foreign_script(0xbb))],
    );
    req.inputs[0].prev_hash = tx.tx_hash();
    req.inputs[0].value_in = value;
    req.inputs[0].prev_script = script;

    // Prefix: accepted.
    req.inputs[0].prev_tx_prefix = Some(tx.serialize_prefix());
    req.verify_prev_txs()
        .expect("a prefix serialization verifies");

    // Full: refused (and its SER_FULL header would hash to a different value anyway).
    req.inputs[0].prev_tx_prefix = Some(tx.serialize_full());
    assert!(
        matches!(
            req.verify_prev_txs(),
            Err(Error::InvalidRequest(m)) if m.contains("unparseable")
        ),
        "a full serialization must be refused"
    );

    // The prefix really is the smaller half.
    assert!(tx.serialize_prefix().len() < tx.serialize_full().len());
}

#[test]
fn review_owned_distinguishes_non_standard_scripts_by_hex() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);
    let acct = m.account_key(&secp, 0).unwrap();
    let own_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let input_script = p2pkh_script(&hash160(&own_key.compressed_pubkey(&secp))).to_vec();

    let script_a = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let script_b = vec![0x6a, 0x04, 0xca, 0xfe, 0xba, 0xbe];
    let req = basic_request(
        input_script,
        vec![recipient(10_000, script_a), recipient(20_000, script_b)],
    );
    let summary = req.review_owned(&secp, &account).unwrap();
    assert_eq!(summary.recipients.len(), 2);
    assert_eq!(
        summary.recipients[0].0,
        "<non-standard script: 6a04deadbeef>"
    );
    assert_eq!(
        summary.recipients[1].0,
        "<non-standard script: 6a04cafebabe>"
    );
    assert_ne!(summary.recipients[0].0, summary.recipients[1].0);
}

/// `review_owned` must prove INPUT ownership, not just output ownership.
///
/// `verify_prev_txs` proves an input's amount is real; it says nothing about whose
/// coin it is. So a foreign input with a genuine funding transaction used to pass
/// review, and `input_total`/`fee` were sums over coins the device had not
/// established it controlled — inflating the total a user is shown and making an
/// outsized fee look proportionate to it. `sign_request` refused later, but a
/// firmware that reviews with dcr-rs and signs with its own code never saw that.
#[test]
fn review_owned_proves_input_ownership() {
    let secp = Secp256k1::new();
    let m = master();
    let account = account_pub(&secp, &m);
    let acct = m.account_key(&secp, 0).unwrap();

    // Input 0: genuinely ours.
    let own_key = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let own_script = p2pkh_script(&hash160(&own_key.compressed_pubkey(&secp))).to_vec();
    let (own_hash, own_prefix) = funding_for(100_000, &own_script);

    // Input 1: someone else's coin, with a REAL funding transaction, so
    // verify_prev_txs is perfectly happy with it.
    let foreign = p2pkh_script(&[0xcd; 20]).to_vec();
    let (foreign_hash, foreign_prefix) = funding_for(500_000, &foreign);

    let mk = |hash, script: Vec<u8>, prefix, value, index| InputMeta {
        prev_hash: hash,
        prev_index: 0,
        tree: 0,
        sequence: 0xffff_ffff,
        value_in: value,
        branch: BRANCH_EXTERNAL,
        index,
        prev_script: script,
        prev_tx_prefix: Some(prefix),
    };

    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![
            mk(own_hash, own_script, own_prefix, 100_000, 0),
            mk(foreign_hash, foreign, foreign_prefix, 500_000, 1),
        ],
        outputs: vec![recipient(590_000, foreign_script(0xbb))],
        account_fp: None,
        network: None,
    };

    // Structurally fine, and the amounts genuinely check out against the funding
    // transactions — the lie is purely about ownership.
    req.validate()
        .expect("amounts verify; only ownership is false");

    assert!(
        matches!(
            req.review_owned(&secp, &account),
            Err(Error::ScriptMismatch)
        ),
        "the display path must refuse an input it cannot derive"
    );
    // The other two entry points agree.
    assert!(matches!(
        req.check_owned_inputs(&secp, &account),
        Err(Error::ScriptMismatch)
    ));
    assert_eq!(sign_request(&secp, &m, &req), Err(Error::ScriptMismatch));
}

/// The summary must report the transaction's timing fields, because they are
/// signed verbatim and no amount on the screen reveals them.
///
/// A companion can hand over a send whose addresses and amounts review as
/// completely ordinary while its lock time sits far above the current chain
/// height. dcrd calls such a transaction non-final and will not relay it, so the
/// send simply does not happen — nothing is stolen, but a review screen that
/// cannot say so is describing a transaction other than the one being signed.
///
/// The lowered sequence is on the SECOND input on purpose: finality is a property
/// of every input at once, so a check that looked only at the first would call
/// this transaction final.
#[test]
fn review_owned_reports_lock_time_expiry_and_nonfinal_sequence() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let account = account_pub(&secp, &m);
    let key0 = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let script0 = p2pkh_script(&hash160(&key0.compressed_pubkey(&secp))).to_vec();

    // Two of our own inputs from one funding transaction, 100_000 each, 190_000
    // to a stranger: an entirely ordinary send.
    let (prev_hash, prev_prefix) = funding_two_outputs(100_000, &script0);
    let mut plain = basic_request(script0, vec![recipient(190_000, foreign_script(0xee))]);
    plain.inputs[0].prev_hash = prev_hash;
    plain.inputs[0].prev_tx_prefix = Some(prev_prefix);
    let mut second = plain.inputs[0].clone();
    second.prev_index = 1;
    plain.inputs.push(second);

    let plain_summary = plain.review_owned(&secp, &account).unwrap();
    assert_eq!(plain_summary.lock_time, 0);
    assert_eq!(plain_summary.expiry, 0);
    assert!(
        !plain_summary.has_nonfinal_sequence,
        "every input sits at wire.MaxTxInSequenceNum"
    );

    // The same addresses and the same amounts, delayed: a lock time far above any
    // plausible current height, armed by one input dropped below the maximum.
    let mut delayed = plain.clone();
    delayed.lock_time = 9_000_000;
    delayed.expiry = 9_000_100;
    delayed.inputs[1].sequence = 0xffff_fffe;

    let summary = delayed.review_owned(&secp, &account).unwrap();
    assert_eq!(
        summary.recipients, plain_summary.recipients,
        "everything the old summary showed is byte-for-byte identical"
    );
    assert_eq!(summary.fee, plain_summary.fee);
    assert_eq!(summary.lock_time, 9_000_000);
    assert_eq!(summary.expiry, 9_000_100);
    assert!(
        summary.has_nonfinal_sequence,
        "one input below the maximum makes the whole transaction non-final"
    );

    // And the summary must describe the transaction that is actually SIGNED, not
    // merely echo the request struct back.
    let signed = sign_request(&secp, &m, &delayed).unwrap();
    let tx = MsgTx::parse_full(&signed).unwrap();
    assert_eq!(tx.lock_time, summary.lock_time);
    assert_eq!(tx.expiry, summary.expiry);
    assert_eq!(
        tx.tx_in.iter().any(|i| i.sequence != 0xffff_ffff),
        summary.has_nonfinal_sequence
    );
}

/// `sign_p2pkh_input` derives the published pubkey from the signing key itself, so
/// a signature made by one key can no longer be published alongside another key's
/// pubkey — a combination that produced a canonical, normal-length, completely
/// unspendable sigScript.
#[test]
fn signing_binds_the_key_to_the_script() {
    use dcr_rs::sign::sign_p2pkh_input;

    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let key_a = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let key_b = acct.address_key(&secp, BRANCH_EXTERNAL, 1).unwrap();
    let script_a = p2pkh_script(&hash160(&key_a.compressed_pubkey(&secp))).to_vec();

    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [3u8; 32],
                index: 0,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: 100_000,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: Vec::new(),
        }],
        tx_out: vec![TxOut {
            value: 90_000,
            version: 0,
            pk_script: foreign_script(0xaa),
        }],
        lock_time: 0,
        expiry: 0,
    };

    // The matching key signs, and the sigScript publishes exactly its own pubkey.
    let ss = sign_p2pkh_input(&secp, &tx, 0, &script_a, &key_a.secret).expect("matching key signs");
    let pk_len = ss[ss.len() - 34] as usize;
    assert_eq!(pk_len, 33);
    assert_eq!(
        &ss[ss.len() - 33..],
        &key_a.compressed_pubkey(&secp)[..],
        "the published pubkey must be the signing key's own"
    );

    // A different key for the same script is refused rather than producing a
    // plausible-looking, unspendable script.
    assert_eq!(
        sign_p2pkh_input(&secp, &tx, 0, &script_a, &key_b.secret),
        Err(Error::ScriptMismatch)
    );

    // Out-of-range input index still errors on the un-cached path.
    assert_eq!(
        sign_p2pkh_input(&secp, &tx, 9, &script_a, &key_a.secret),
        Err(Error::SigHashIndex)
    );
}

/// Pins the shared-funder ceiling documented on `MAX_PACKAGE_BYTES`.
///
/// `prev_tx_prefix` is per-input and nothing deduplicates it, so inputs spending
/// several outputs of one large transaction each carry a copy of it. The advertised
/// `MAX_INPUTS` is therefore unreachable for that shape. It fails closed, which is
/// why this is a documented limit rather than a bug, but it should not be able to
/// change silently.
#[test]
fn shared_funder_package_size_is_the_binding_limit() {
    use dcr_rs::airgap::{MAX_INPUTS, MAX_PACKAGE_BYTES};

    let script = p2pkh_script(&[0x5a; 20]).to_vec();
    // One funding transaction with many outputs, as a payout transaction has.
    let funder = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [1u8; 32],
                index: 0,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: 1_000_000_000,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x5a; 107],
        }],
        tx_out: (0..1000)
            .map(|_| TxOut {
                value: 1_000_000,
                version: 0,
                pk_script: script.clone(),
            })
            .collect(),
        lock_time: 0,
        expiry: 0,
    };
    let prefix = funder.serialize_prefix();
    let hash = funder.tx_hash();

    let package_for = |n: usize| {
        let req = SignRequest {
            format_version: FORMAT_VERSION,
            tx_version: 1,
            account: 0,
            lock_time: 0,
            expiry: 0,
            inputs: (0..n)
                .map(|i| InputMeta {
                    prev_hash: hash,
                    prev_index: i as u32,
                    tree: 0,
                    sequence: 0xffff_ffff,
                    value_in: 1_000_000,
                    branch: BRANCH_EXTERNAL,
                    index: i as u32,
                    prev_script: script.clone(),
                    prev_tx_prefix: Some(prefix.clone()),
                })
                .collect(),
            outputs: vec![recipient(1_000_000 * n as i64 - 20_000, script.clone())],
            account_fp: None,
            network: None,
        };
        encode_sign_request(&req).unwrap()
    };

    // A handful of inputs from a large funder is fine...
    let small = package_for(5);
    assert!(small.len() < MAX_PACKAGE_BYTES);
    assert!(decode_sign_request(&small).is_ok());

    // ...but nowhere near MAX_INPUTS (1000): each input repeats the whole 36 KB
    // prefix, so the size cap binds first by two orders of magnitude.
    assert_eq!(MAX_INPUTS, 1000);
    let large = package_for(20);
    assert!(
        large.len() > MAX_PACKAGE_BYTES,
        "20 inputs sharing a 1000-output funder should exceed the cap ({} B)",
        large.len()
    );
    // Fails closed, with the size error rather than anything unsafe.
    assert!(matches!(
        decode_sign_request(&large),
        Err(Error::InvalidRequest(m)) if m.contains("too large")
    ));
}

/// Only script version 0 outputs are standard P2PKH; `verify_prev_txs` (and
/// therefore `validate` / `review_owned` / `sign_request`) must refuse a
/// funding output carrying a non-zero script version, mirroring the output-side
/// script version check in `validate`.
#[test]
fn verify_prev_txs_refuses_non_v0_funding_output() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let key0 = acct.address_key(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let script0 = p2pkh_script(&hash160(&key0.compressed_pubkey(&secp))).to_vec();
    let value = 100_000;

    let funding = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: value,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: vec![TxOut {
            value,
            version: 1,
            pk_script: script0.clone(),
        }],
        lock_time: 0,
        expiry: 0,
    };

    let mut req = basic_request(script0, vec![recipient(90_000, foreign_script(0xcc))]);
    req.inputs[0].prev_hash = funding.tx_hash();
    req.inputs[0].prev_tx_prefix = Some(funding.serialize_prefix());

    match req.verify_prev_txs() {
        Err(Error::InvalidRequest(msg)) => assert!(
            msg.contains("script version"),
            "must reject on funding output script version: {msg}"
        ),
        other => panic!("non-v0 funding output must be refused, got {other:?}"),
    }
    assert!(matches!(
        req.validate(),
        Err(Error::InvalidRequest(msg)) if msg.contains("script version")
    ));
    assert!(matches!(
        sign_request(&secp, &m, &req),
        Err(Error::InvalidRequest(msg)) if msg.contains("script version")
    ));
}

/// The structural rules of `validate` that nothing else enforces, each broken on
/// its own in a package that is otherwise valid, and each matched on its exact
/// message.
///
/// None of these had a test: every one could be deleted from `validate` with
/// the whole suite still passing. Unlike an unknown branch or a hardened index,
/// which derivation refuses a second time, nothing after `validate` looks at the
/// transaction version, an output's script version, the sign of an amount, or
/// whether a path is half-present. Matching the message rather than the variant
/// is what makes each case fail when its own rule goes missing, since a broken
/// package usually trips some later rule as well.
#[test]
fn validate_refuses_each_structural_rule_by_name() {
    let valid = || {
        basic_request(
            foreign_script(0x11),
            vec![recipient(99_000, foreign_script(0xcc))],
        )
    };
    valid().validate().expect("the unbroken fixture validates");

    let refused = |req: SignRequest, want: &str| match req.validate() {
        Err(Error::InvalidRequest(msg)) => assert_eq!(msg, want),
        other => panic!("expected InvalidRequest({want:?}), got {other:?}"),
    };

    // Nothing to spend, and nothing to pay.
    let mut req = valid();
    req.inputs.clear();
    refused(req, "transaction has no inputs or outputs");
    let mut req = valid();
    req.outputs.clear();
    refused(req, "transaction has no inputs or outputs");

    // Only version 1 is signed. `ReviewSummary::has_nonfinal_sequence` leans on
    // this: from version 2 on, dcrd gives the sequence numbers a meaning the
    // summary does not show.
    for version in [0, 2, 3] {
        let mut req = valid();
        req.tx_version = version;
        refused(req, "unsupported transaction version");
    }

    // An input worth nothing, or less.
    for value_in in [0, -1] {
        let mut req = valid();
        req.inputs[0].value_in = value_in;
        refused(req, "non-positive input amount");
    }

    // A negative output. Zero is allowed; only the sign is refused.
    let mut req = valid();
    req.outputs[0].value = -1;
    refused(req, "negative output amount");

    // A script version the network would never mine.
    let mut req = valid();
    req.outputs[0].version = 1;
    refused(req, "unsupported output script version");

    // Half a derivation path, either half.
    let mut req = valid();
    req.outputs[0].branch = Some(BRANCH_INTERNAL);
    refused(
        req,
        "output branch and index must both be present or both absent",
    );
    let mut req = valid();
    req.outputs[0].index = Some(0);
    refused(
        req,
        "output branch and index must both be present or both absent",
    );

    // Input missing its funding prefix.
    let mut req = valid();
    req.inputs[0].prev_tx_prefix = None;
    refused(req, "input without prev_tx_prefix");

    // Change flag disagreeing with derivation-path presence, in both directions.
    let mut req = valid();
    req.outputs[0].is_change = true;
    refused(req, "change output must carry its derivation path");
    let mut req = valid();
    req.outputs[0].branch = Some(BRANCH_INTERNAL);
    req.outputs[0].index = Some(0);
    refused(req, "non-change output must not carry a derivation path");

    // Out-of-schema change output branch and hardened output index.
    let mut req = valid();
    req.outputs[0].is_change = true;
    req.outputs[0].branch = Some(2);
    req.outputs[0].index = Some(0);
    refused(req, "unknown output derivation branch");
    let mut req = valid();
    req.outputs[0].is_change = true;
    req.outputs[0].branch = Some(BRANCH_INTERNAL);
    req.outputs[0].index = Some(dcr_rs::hd::HARDENED);
    refused(req, "hardened output address index");

    // Non-P2PKH prev_script on tree == 0 (including a 26-byte stake script).
    let mut req = valid();
    req.inputs[0].prev_script = vec![0x6a, 0x02, 0xde, 0xad];
    refused(req, "regular-tree input must spend a P2PKH output");
    let mut req = valid();
    req.inputs[0].prev_script =
        dcr_rs::address::stake_p2pkh_script(dcr_rs::address::StakeTag::SstxChange, &[0x11; 20])
            .to_vec();
    refused(req, "regular-tree input must spend a P2PKH output");

    // Oversized output pk_script exceeds MAX_SCRIPT_BYTES.
    let mut req = valid();
    req.outputs[0].pk_script = vec![0x00; dcr_rs::airgap::MAX_SCRIPT_BYTES + 1];
    refused(req, "output script exceeds size limit");

    // Duplicate (prev_hash, prev_index) across tree == 0 and tree == 1 must be
    // refused by validate() directly (both small quadratic and >16 sorted paths).
    let stake_script =
        dcr_rs::address::stake_p2pkh_script(dcr_rs::address::StakeTag::SstxChange, &[0x11; 20])
            .to_vec();
    let (stake_hash, stake_prefix) = funding_for(100_000, &stake_script);
    let mut cross_tree = valid();
    cross_tree.inputs.push(InputMeta {
        prev_hash: cross_tree.inputs[0].prev_hash,
        prev_index: cross_tree.inputs[0].prev_index,
        tree: 1,
        sequence: 0xffff_ffff,
        value_in: 100_000,
        branch: BRANCH_EXTERNAL,
        index: 0,
        prev_script: stake_script.clone(),
        prev_tx_prefix: Some(stake_prefix),
    });
    cross_tree.outputs[0].value = 199_000;
    refused(cross_tree, "same coin listed twice");

    // Sorted path (> SORT_DEDUP_THRESHOLD = 16 inputs) with cross-tree dup.
    let mut big_dup = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: (0u32..18)
            .map(|i| {
                let s = foreign_script(0x11);
                let (h, p) = funding_for(10_000 + i as i64, &s);
                InputMeta {
                    prev_hash: h,
                    prev_index: 0,
                    tree: 0,
                    sequence: 0xffff_ffff,
                    value_in: 10_000 + i as i64,
                    branch: BRANCH_EXTERNAL,
                    index: i,
                    prev_script: s,
                    prev_tx_prefix: Some(p),
                }
            })
            .collect(),
        outputs: vec![recipient(180_000, foreign_script(0xcc))],
        account_fp: None,
        network: None,
    };
    big_dup.inputs[17].prev_hash = big_dup.inputs[0].prev_hash;
    big_dup.inputs[17].prev_index = big_dup.inputs[0].prev_index;
    big_dup.inputs[17].tree = 1;
    big_dup.inputs[17].prev_script = stake_script;
    big_dup.inputs[17].prev_tx_prefix =
        Some(funding_for(big_dup.inputs[17].value_in, &big_dup.inputs[17].prev_script).1);
    let _ = stake_hash;
    refused(big_dup, "same coin listed twice");
}

/// The fee ceiling, on both of its edges.
///
/// A fee is refused only when it is above `FEE_ALWAYS_ALLOWED_ATOMS` AND more
/// than `1 / MAX_FEE_FRACTION_DIVISOR` of the inputs. Both comparisons are
/// strict, and each boundary below sits exactly on one of them, so loosening or
/// tightening either by a single atom fails a case here. The funding
/// transaction always pays exactly `value_in`, so the fee rule is the only one
/// that can fire.
#[test]
fn validate_fee_ceiling_boundaries() {
    use dcr_rs::airgap::{FEE_ALWAYS_ALLOWED_ATOMS, MAX_FEE_FRACTION_DIVISOR};

    let with_fee = |value_in: i64, fee: i64| {
        let script = foreign_script(0x11);
        let (prev_hash, prev_prefix) = funding_for(value_in, &script);
        let mut req = basic_request(
            script,
            vec![recipient(value_in - fee, foreign_script(0xcc))],
        );
        req.inputs[0].value_in = value_in;
        req.inputs[0].prev_hash = prev_hash;
        req.inputs[0].prev_tx_prefix = Some(prev_prefix);
        req
    };
    let refused = |req: SignRequest| match req.validate() {
        Err(Error::InvalidRequest(msg)) => assert_eq!(msg, "fee is implausibly large"),
        other => panic!("expected the fee ceiling to refuse, got {other:?}"),
    };

    // At the always-allowed amount the proportion does not matter: here the
    // fee is the whole input, as when sweeping dust.
    with_fee(FEE_ALWAYS_ALLOWED_ATOMS, FEE_ALWAYS_ALLOWED_ATOMS)
        .validate()
        .expect("a fee of exactly FEE_ALWAYS_ALLOWED_ATOMS is allowed at any share");

    // One atom above it, the same shape is refused.
    refused(with_fee(
        FEE_ALWAYS_ALLOWED_ATOMS + 1,
        FEE_ALWAYS_ALLOWED_ATOMS + 1,
    ));

    // Above the always-allowed amount, exactly one part in
    // MAX_FEE_FRACTION_DIVISOR of the inputs is still allowed...
    let fee = 2 * FEE_ALWAYS_ALLOWED_ATOMS;
    let value_in = fee * MAX_FEE_FRACTION_DIVISOR;
    with_fee(value_in, fee)
        .validate()
        .expect("a fee of exactly 1/MAX_FEE_FRACTION_DIVISOR of the inputs is allowed");

    // ...and one atom more is not.
    refused(with_fee(value_in, fee + 1));
}

/// `decode_sign_request` must enforce `MAX_INPUTS` and `MAX_OUTPUTS` while
/// decoding CBOR, not only in `validate()`, so a compact hostile payload inside
/// `MAX_PACKAGE_BYTES` cannot amplify into tens of thousands of structs.
#[test]
fn decode_enforces_input_and_output_caps() {
    use dcr_rs::airgap::{MAX_INPUTS, MAX_OUTPUTS, MAX_PACKAGE_BYTES};

    // Minimal valid-schema OutputMeta `[0, 0, h'', false]` = 5 bytes on wire.
    const COMPACT_OUTPUT: [u8; 5] = [0x84, 0x00, 0x00, 0x40, 0xf4];
    // Minimal valid-schema InputMeta `[h'<32 zeros>', 0, 0, 0, 0, 0, 0, h'']` = 42 bytes.
    let mut compact_input = Vec::with_capacity(42);
    compact_input.extend_from_slice(&[0x88, 0x58, 0x20]);
    compact_input.extend_from_slice(&[0u8; 32]);
    compact_input.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40]);
    assert_eq!(compact_input.len(), 42);

    let encode_cbor_array_hdr = |buf: &mut Vec<u8>, len: u32| {
        if len <= 23 {
            buf.push(0x80 | (len as u8));
        } else if len <= u8::MAX as u32 {
            buf.push(0x98);
            buf.push(len as u8);
        } else if len <= u16::MAX as u32 {
            buf.push(0x99);
            buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            buf.push(0x9a);
            buf.extend_from_slice(&len.to_be_bytes());
        }
    };

    let build_with_outputs = |count: u32, indef: bool| {
        let mut buf = vec![0x87, FORMAT_VERSION, 0x01, 0x00, 0x00, 0x00, 0x80];
        if indef {
            buf.push(0x9f);
        } else {
            encode_cbor_array_hdr(&mut buf, count);
        }
        for _ in 0..count {
            buf.extend_from_slice(&COMPACT_OUTPUT);
        }
        if indef {
            buf.push(0xff);
        }
        buf
    };

    let build_with_inputs = |count: u32, indef: bool| {
        let mut buf = vec![0x87, FORMAT_VERSION, 0x01, 0x00, 0x00, 0x00];
        if indef {
            buf.push(0x9f);
        } else {
            encode_cbor_array_hdr(&mut buf, count);
        }
        for _ in 0..count {
            buf.extend_from_slice(&compact_input);
        }
        if indef {
            buf.push(0xff);
        }
        buf.push(0x80); // empty outputs
        buf
    };

    // Exactly MAX_OUTPUTS decodes (definite and indefinite), one more is refused.
    let ok_out_def = build_with_outputs(MAX_OUTPUTS as u32, false);
    assert_eq!(
        decode_sign_request(&ok_out_def).unwrap().outputs.len(),
        MAX_OUTPUTS
    );
    let ok_out_indef = build_with_outputs(MAX_OUTPUTS as u32, true);
    assert_eq!(
        decode_sign_request(&ok_out_indef).unwrap().outputs.len(),
        MAX_OUTPUTS
    );
    for indef in [false, true] {
        let over = build_with_outputs(MAX_OUTPUTS as u32 + 1, indef);
        assert!(over.len() < MAX_PACKAGE_BYTES);
        assert_eq!(
            decode_sign_request(&over).unwrap_err(),
            Error::InvalidRequest("too many inputs or outputs"),
            "outputs MAX+1 (indef={indef})"
        );
    }

    // Hostile amplification payload fitting inside MAX_PACKAGE_BYTES (50,000
    // outputs = ~250 KiB) and a declared-huge-length header both fail fast.
    let amplified = build_with_outputs(50_000, false);
    assert!(amplified.len() < MAX_PACKAGE_BYTES);
    assert_eq!(
        decode_sign_request(&amplified).unwrap_err(),
        Error::InvalidRequest("too many inputs or outputs")
    );
    let mut declared_huge = vec![0x87, FORMAT_VERSION, 0x01, 0x00, 0x00, 0x00, 0x80];
    encode_cbor_array_hdr(&mut declared_huge, u32::MAX);
    assert_eq!(
        decode_sign_request(&declared_huge).unwrap_err(),
        Error::InvalidRequest("too many inputs or outputs")
    );

    // Same boundary for inputs (definite and indefinite).
    let ok_in_def = build_with_inputs(MAX_INPUTS as u32, false);
    assert_eq!(
        decode_sign_request(&ok_in_def).unwrap().inputs.len(),
        MAX_INPUTS
    );
    let ok_in_indef = build_with_inputs(MAX_INPUTS as u32, true);
    assert_eq!(
        decode_sign_request(&ok_in_indef).unwrap().inputs.len(),
        MAX_INPUTS
    );
    for indef in [false, true] {
        let over = build_with_inputs(MAX_INPUTS as u32 + 1, indef);
        assert!(over.len() < MAX_PACKAGE_BYTES);
        assert_eq!(
            decode_sign_request(&over).unwrap_err(),
            Error::InvalidRequest("too many inputs or outputs"),
            "inputs MAX+1 (indef={indef})"
        );
    }

    // Truncated SignRequest missing required inputs/outputs still returns Parse.
    let missing_fields = [0x85, FORMAT_VERSION, 0x01, 0x00, 0x00, 0x00];
    assert_eq!(
        decode_sign_request(&missing_fields).unwrap_err(),
        Error::Parse
    );
}

/// Exercise the sorted-index (`n > 16`) duplicate-outpoint and funding-prefix
/// deduplication path in `validate()` and standalone `verify_prev_txs()`:
/// shared funders, non-adjacent duplicates, tampered duplicate-hash prefixes,
/// original-order error precedence, and a full `MAX_INPUTS` consolidation.
#[test]
fn large_input_validate_and_verify_prev_txs_dedup() {
    use dcr_rs::airgap::MAX_INPUTS;

    let script = foreign_script(0x42);
    let mk_distinct = |nonce: u32, value: i64| -> InputMeta {
        let tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_outpoint: OutPoint {
                    hash: [0u8; 32],
                    index: nonce,
                    tree: 0,
                },
                sequence: 0xffff_ffff,
                value_in: value,
                block_height: 0,
                block_index: 0xffff_ffff,
                signature_script: vec![0x00],
            }],
            tx_out: vec![TxOut {
                value,
                version: 0,
                pk_script: script.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        InputMeta {
            prev_hash: tx.tx_hash(),
            prev_index: 0,
            tree: 0,
            sequence: 0xffff_ffff,
            value_in: value,
            branch: BRANCH_EXTERNAL,
            index: 0,
            prev_script: script.clone(),
            prev_tx_prefix: Some(tx.serialize_prefix()),
        }
    };

    // 25 inputs: 23 distinct funding txs plus 2 outputs of one shared funder at
    // non-adjacent indices (2 and 18).
    let (shared_hash, shared_prefix) = funding_two_outputs(100_000, &script);
    let mut inputs: Vec<InputMeta> = (0..25u32).map(|n| mk_distinct(n, 100_000)).collect();
    inputs[2].prev_hash = shared_hash;
    inputs[2].prev_index = 0;
    inputs[2].prev_tx_prefix = Some(shared_prefix.clone());
    inputs[18].prev_hash = shared_hash;
    inputs[18].prev_index = 1;
    inputs[18].prev_tx_prefix = Some(shared_prefix);

    let base = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs,
        outputs: vec![recipient(25 * 100_000 - 10_000, foreign_script(0xee))],
        account_fp: None,
        network: None,
    };
    base.validate().expect("valid 25-input request");
    base.verify_prev_txs()
        .expect("standalone verify_prev_txs passes");

    // Non-adjacent duplicate outpoint (index 3 cloned onto index 19) is caught.
    let mut dup = base.clone();
    dup.inputs[19] = dup.inputs[3].clone();
    assert_eq!(
        dup.validate(),
        Err(Error::InvalidRequest("same coin listed twice"))
    );

    // Tampered funding prefix sharing the same prev_hash at a later index must
    // still hash and fail rather than trusting the earlier verified entry.
    let mut tampered = base.clone();
    let (_, other_prefix) = funding_two_outputs(100_000, &foreign_script(0x99));
    tampered.inputs[18].prev_tx_prefix = Some(other_prefix);
    assert_eq!(
        tampered.verify_prev_txs(),
        Err(Error::InvalidRequest(
            "prev_tx_prefix does not hash to the declared prevout"
        ))
    );
    assert_eq!(
        tampered.validate(),
        Err(Error::InvalidRequest(
            "prev_tx_prefix does not hash to the declared prevout"
        ))
    );

    // Original input error precedence is preserved even when a later failing
    // input has a lexicographically smaller prev_hash.
    let mut ordered = base.clone();
    // Pick two indices where inputs[hi].prev_hash > inputs[lo].prev_hash and
    // place the higher hash at index 0, lower hash at index 24.
    if ordered.inputs[0].prev_hash < ordered.inputs[24].prev_hash {
        ordered.inputs.swap(0, 24);
    }
    assert!(ordered.inputs[0].prev_hash > ordered.inputs[24].prev_hash);
    ordered.inputs[0].prev_index = 9; // past end
    ordered.inputs[24].value_in = 1; // amount mismatch
    assert_eq!(
        ordered.verify_prev_txs(),
        Err(Error::InvalidRequest(
            "prev_index past end of prev_tx_prefix"
        ))
    );

    // Full MAX_INPUTS (1,000) distinct inputs validates and round-trips through CBOR.
    let many_inputs: Vec<InputMeta> = (0..MAX_INPUTS as u32)
        .map(|n| mk_distinct(n, 100_000))
        .collect();
    let full_req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: many_inputs,
        outputs: vec![recipient(
            MAX_INPUTS as i64 * 100_000 - 10_000,
            foreign_script(0xee),
        )],
        account_fp: None,
        network: None,
    };
    let encoded = encode_sign_request(&full_req).unwrap();
    let decoded = decode_sign_request(&encoded).unwrap();
    decoded.validate().expect("1,000-input package validates");
}

/// Exercises both `BRANCH_EXTERNAL` and `BRANCH_INTERNAL` inputs alongside a
/// `BRANCH_INTERNAL` change output so `sign_request`'s branch-pubkey cache
/// handoff from change verification into input signing is verified end to end.
#[test]
fn sign_request_multi_branch_inputs_with_internal_change_verifies() {
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let acct_pub = acct.neuter(&secp);

    let paths = [
        (BRANCH_EXTERNAL, 0u32),
        (BRANCH_INTERNAL, 2u32),
        (BRANCH_EXTERNAL, 5u32),
        (BRANCH_INTERNAL, 7u32),
    ];
    let mut inputs = Vec::new();
    let mut expected_scripts = Vec::new();
    let mut expected_pks = Vec::new();
    for &(branch, index) in &paths {
        let pk = acct_pub.pubkey_at(&secp, branch, index).unwrap();
        let script = p2pkh_script(&hash160(&pk)).to_vec();
        let (prev_hash, prev_prefix) = funding_for(100_000, &script);
        inputs.push(InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: 0xffff_ffff,
            value_in: 100_000,
            branch,
            index,
            prev_script: script.clone(),
            prev_tx_prefix: Some(prev_prefix),
        });
        expected_scripts.push(script);
        expected_pks.push(pk);
    }

    let chg_pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 9).unwrap();
    let chg_script = p2pkh_script(&hash160(&chg_pk)).to_vec();
    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs,
        outputs: vec![
            recipient(250_000, foreign_script(0xee)),
            change_at(140_000, chg_script, BRANCH_INTERNAL, 9),
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: None,
    };

    req.check_owned_inputs(&secp, &acct_pub).unwrap();
    let review = req.review_owned(&secp, &acct_pub).unwrap();
    assert_eq!(review.inputs.len(), 4);
    assert_eq!(review.recipients.len(), 1);
    assert_eq!(review.change.len(), 1);
    assert_eq!(review.fee, 10_000);

    let signed = sign_request(&secp, &m, &req).unwrap();
    let tx = MsgTx::parse_full(&signed).unwrap();
    assert_eq!(tx.tx_in.len(), 4);
    for (idx, (script, want_pk)) in expected_scripts.iter().zip(&expected_pks).enumerate() {
        let ss = &tx.tx_in[idx].signature_script;
        let l1 = ss[0] as usize;
        assert_eq!(ss[l1], 0x01);
        let der = &ss[1..l1];
        let l2 = ss[1 + l1] as usize;
        let pk_bytes = &ss[2 + l1..2 + l1 + l2];
        assert_eq!(pk_bytes, want_pk.as_slice());

        let sighash = signature_hash_all(&tx, idx, script).unwrap();
        let sig = Signature::from_der(der).unwrap();
        let pk = PublicKey::from_slice(pk_bytes).unwrap();
        secp.verify_ecdsa(&Message::from_digest(sighash), &sig, &pk)
            .expect("multi-branch signature must verify");
    }
}

/// End-to-end streaming signing above `WITNESS_STACK_CAP` (260 inputs reusing
/// a small set of wallet addresses) exercises `WitnessSighashCursor`'s
/// incremental zero-prefix path, `BranchPubCache`'s leaf memoization, and
/// single-buffer `sign_request` serialization.
#[test]
fn sign_request_large_consolidation_above_witness_stack_cap_verifies() {
    const N_IN: usize = 260;
    let secp = Secp256k1::new();
    let m = master();
    let acct = m.account_key(&secp, 0).unwrap();
    let acct_pub = acct.neuter(&secp);

    // 4 distinct addresses reused across 260 inputs to exercise leaf caching too.
    let mut addrs = Vec::new();
    for i in 0u32..4 {
        let pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, i).unwrap();
        let script = p2pkh_script(&hash160(&pk)).to_vec();
        addrs.push((i, pk, script));
    }

    // One funding tx with 260 outputs so `verify_prev_txs` also exercises
    // `extract_prefix_output_verified` early termination.
    let funding_tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0x22; 32],
                index: 0,
                tree: 0,
            },
            sequence: 0xffff_ffff,
            value_in: (N_IN as i64) * 100_000,
            block_height: 0,
            block_index: 0xffff_ffff,
            signature_script: vec![0x00],
        }],
        tx_out: (0..N_IN)
            .map(|idx| TxOut {
                value: 100_000,
                version: 0,
                pk_script: addrs[idx % 4].2.clone(),
            })
            .collect(),
        lock_time: 0,
        expiry: 0,
    };
    let prev_hash = funding_tx.tx_hash();
    let prev_prefix = funding_tx.serialize_prefix();

    let inputs: Vec<InputMeta> = (0..N_IN)
        .map(|idx| {
            let (addr_idx, _, ref script) = addrs[idx % 4];
            InputMeta {
                prev_hash,
                prev_index: idx as u32,
                tree: 0,
                sequence: 0xffff_ffff,
                value_in: 100_000,
                branch: BRANCH_EXTERNAL,
                index: addr_idx,
                prev_script: script.clone(),
                prev_tx_prefix: Some(prev_prefix.clone()),
            }
        })
        .collect();

    let chg_pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 0).unwrap();
    let chg_script = p2pkh_script(&hash160(&chg_pk)).to_vec();
    let total_in = (N_IN as i64) * 100_000;
    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs,
        outputs: vec![
            recipient(total_in - 500_000, foreign_script(0xee)),
            change_at(450_000, chg_script, BRANCH_INTERNAL, 0),
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: None,
    };

    let review = req.review_owned(&secp, &acct_pub).unwrap();
    assert_eq!(review.inputs.len(), N_IN);
    assert_eq!(review.fee, 50_000);

    let signed = sign_request(&secp, &m, &req).unwrap();
    let tx = MsgTx::parse_full(&signed).unwrap();
    assert_eq!(tx.tx_in.len(), N_IN);
    let prefix_hash = dcr_rs::sighash::prefix_hash_all(&tx);
    for idx in [0, 1, 63, 64, 224, 225, 226, N_IN - 1] {
        let (_, ref want_pk, ref script) = addrs[idx % 4];
        let ss = &tx.tx_in[idx].signature_script;
        let l1 = ss[0] as usize;
        assert_eq!(ss[l1], 0x01);
        let der = &ss[1..l1];
        let l2 = ss[1 + l1] as usize;
        let pk_bytes = &ss[2 + l1..2 + l1 + l2];
        assert_eq!(pk_bytes, want_pk.as_slice());

        let sighash =
            dcr_rs::sighash::signature_hash_all_cached(&tx, idx, script, &prefix_hash).unwrap();
        let sig = Signature::from_der(der).unwrap();
        let pk = PublicKey::from_slice(pk_bytes).unwrap();
        secp.verify_ecdsa(&Message::from_digest(sighash), &sig, &pk)
            .expect("streaming large-consolidation signature must verify");
    }
}
