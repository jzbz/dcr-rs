// SPDX-License-Identifier: ISC
//! Integration tests for multi-network, multi-account, OP_RETURN, SStx ticket
//! purchases, stake-tree spends, and air-gapped Decred message signing.

#![cfg(all(feature = "airgap", feature = "mnemonic"))]

use dcr_rs::address::{
    build_sstx_commitment_script, p2pkh_script, stake_p2pkh_script, stake_p2sh_script, Address,
    AddressKind, StakeTag,
};
use dcr_rs::airgap::{
    decode_message_sign_request, decode_sign_request, encode_message_sign_request,
    encode_sign_request, sign_message_request, sign_request, InputMeta, MessageSignRequest,
    OutputMeta, SignRequest, TxKind, FORMAT_VERSION, MAX_MESSAGE_BYTES, MESSAGE_FORMAT_VERSION,
};
use dcr_rs::hashing::hash160;
use dcr_rs::hd::{ExtPrivKey, BRANCH_EXTERNAL, BRANCH_INTERNAL};
use dcr_rs::message::verify_message;
use dcr_rs::secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1};
use dcr_rs::sighash::signature_hash_all;
use dcr_rs::tx::{MsgTx, OutPoint, TxIn, TxOut, MAX_TX_IN_SEQUENCE};
use dcr_rs::{Error, Network};

const ENTROPY_HEX: &str = "348360ae0a69b1883b0dfc060136108dfcabe9f4bf8af3e866b742fb53f1caa5";

fn master_for(network: Network) -> ExtPrivKey {
    let entropy = hex::decode(ENTROPY_HEX).unwrap();
    ExtPrivKey::from_entropy(&entropy, "", network).unwrap()
}

fn funding_for(value: i64, script: &[u8]) -> ([u8; 32], Vec<u8>) {
    let tx = MsgTx {
        version: 1,
        tx_in: vec![TxIn {
            previous_outpoint: OutPoint {
                hash: [0u8; 32],
                index: 0xffff_ffff,
                tree: 0,
            },
            sequence: MAX_TX_IN_SEQUENCE,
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

fn verify_signed_p2pkh_inputs(
    secp: &Secp256k1<dcr_rs::secp256k1::All>,
    signed_bytes: &[u8],
    prev_scripts: &[Vec<u8>],
) {
    let tx = MsgTx::parse_full(signed_bytes).unwrap();
    assert_eq!(tx.tx_in.len(), prev_scripts.len());
    for (idx, (inp, prev_script)) in tx.tx_in.iter().zip(prev_scripts.iter()).enumerate() {
        let sig_script = &inp.signature_script;
        let sig_push_len = sig_script[0] as usize;
        let der_with_ht = &sig_script[1..1 + sig_push_len];
        assert_eq!(*der_with_ht.last().unwrap(), 0x01);
        let der = &der_with_ht[..der_with_ht.len() - 1];
        let pk_pos = 1 + sig_push_len;
        let pk_len = sig_script[pk_pos] as usize;
        assert_eq!(pk_len, 33);
        let pk_bytes = &sig_script[pk_pos + 1..pk_pos + 1 + pk_len];
        let sig = Signature::from_der(der).unwrap();
        let pk = PublicKey::from_slice(pk_bytes).unwrap();
        let digest = signature_hash_all(&tx, idx, prev_script).unwrap();
        secp.verify_ecdsa(&Message::from_digest(digest), &sig, &pk)
            .expect("ECDSA signature must verify against Decred sighash");
    }
}

#[test]
fn testnet3_multi_account_send_and_cross_network_rejection() {
    let secp = Secp256k1::new();
    let tm = master_for(Network::Testnet);
    let mm = master_for(Network::Mainnet);
    let acct2 = tm.account_key(&secp, 2).unwrap();
    let acct2_pub = acct2.neuter(&secp);
    let main_acct2_pub = mm.account_key(&secp, 2).unwrap().neuter(&secp);

    let in_pk = acct2_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 3).unwrap();
    let in_script = p2pkh_script(&hash160(&in_pk)).to_vec();
    let chg_pk = acct2_pub.pubkey_at(&secp, BRANCH_INTERNAL, 4).unwrap();
    let chg_script = p2pkh_script(&hash160(&chg_pk)).to_vec();
    let (prev_hash, prev_prefix) = funding_for(500_000, &in_script);

    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 2,
        lock_time: 0,
        expiry: 99_000,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: 500_000,
            branch: BRANCH_EXTERNAL,
            index: 3,
            prev_script: in_script.clone(),
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![
            OutputMeta {
                value: 200_000,
                version: 0,
                pk_script: p2pkh_script(&[0x44; 20]).to_vec(),
                is_change: false,
                branch: None,
                index: None,
            },
            OutputMeta {
                value: 295_000,
                version: 0,
                pk_script: chg_script,
                is_change: true,
                branch: Some(BRANCH_INTERNAL),
                index: Some(4),
            },
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: vec![0x6a, 0x05, b'h', b'e', b'l', b'l', b'o'],
                is_change: false,
                branch: None,
                index: None,
            },
        ],
        account_fp: Some(acct2_pub.fingerprint()),
        network: Some(Network::Testnet.airgap_id()),
    };

    let bytes = encode_sign_request(&req).unwrap();
    let decoded = decode_sign_request(&bytes).unwrap();
    assert_eq!(decoded.resolved_network().unwrap(), Network::Testnet);

    let summary = decoded.review_owned(&secp, &acct2_pub).unwrap();
    assert_eq!(summary.network, Network::Testnet);
    assert_eq!(summary.account, 2);
    assert_eq!(summary.tx_kind, TxKind::Regular);
    assert_eq!(summary.recipients.len(), 1);
    assert!(summary.recipients[0].0.starts_with("Ts"));
    assert_eq!(summary.change.len(), 1);
    assert!(summary.change[0].0.starts_with("Ts"));
    assert_eq!(summary.op_returns, vec![b"hello".to_vec()]);
    assert_eq!(summary.fee, 5_000);

    // Cross-network rejection on both review and signing.
    assert!(matches!(
        decoded.review_owned(&secp, &main_acct2_pub),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        sign_request(&secp, &mm, &decoded),
        Err(Error::InvalidRequest(_))
    ));

    let signed = sign_request(&secp, &tm, &decoded).unwrap();
    verify_signed_p2pkh_inputs(&secp, &signed, &[in_script]);
}

#[test]
fn sstx_ticket_purchase_review_and_signing() {
    let secp = Secp256k1::new();
    let m = master_for(Network::Mainnet);
    let acct = m.account_key(&secp, 0).unwrap();
    let acct_pub = acct.neuter(&secp);

    let in_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let in_script = p2pkh_script(&hash160(&in_pk)).to_vec();
    let vote_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 1).unwrap();
    let vote_hash = hash160(&vote_pk);
    let vote_script = stake_p2pkh_script(StakeTag::Sstx, &vote_hash).to_vec();
    let reward_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 2).unwrap();
    let reward_hash = hash160(&reward_pk);
    let chg_pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 0).unwrap();
    let chg_script = stake_p2pkh_script(StakeTag::SstxChange, &hash160(&chg_pk)).to_vec();

    let input_val = 10_000_000_000i64; // 100 DCR
    let ticket_price = 6_000_000_000i64; // 60 DCR
    let fee = 5_400i64;
    let change_val = input_val - ticket_price - fee;
    let commit_amount = input_val - change_val; // ticket_price + fee
    let commit_script =
        build_sstx_commitment_script(AddressKind::P2pkh, &reward_hash, commit_amount, 0x5858)
            .unwrap()
            .to_vec();

    let (prev_hash, prev_prefix) = funding_for(input_val, &in_script);

    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 500_000,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: input_val,
            branch: BRANCH_EXTERNAL,
            index: 0,
            prev_script: in_script.clone(),
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![
            OutputMeta {
                value: ticket_price,
                version: 0,
                pk_script: vote_script,
                is_change: false,
                branch: None,
                index: None,
            },
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: commit_script,
                is_change: false,
                branch: None,
                index: None,
            },
            OutputMeta {
                value: change_val,
                version: 0,
                pk_script: chg_script,
                is_change: true,
                branch: Some(BRANCH_INTERNAL),
                index: Some(0),
            },
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: None,
    };

    let summary = req.review_owned(&secp, &acct_pub).unwrap();
    assert_eq!(summary.tx_kind, TxKind::TicketPurchase);
    assert_eq!(summary.fee, fee);
    assert_eq!(summary.change.len(), 1);
    assert_eq!(summary.change[0].1, change_val);
    assert!(summary.recipients.is_empty());
    let ticket = summary.ticket.as_ref().expect("ticket details");
    assert_eq!(ticket.ticket_price, ticket_price);
    assert_eq!(
        ticket.voting_address,
        Address::p2pkh(vote_hash, Network::Mainnet).encode()
    );
    assert!(!ticket.voting_is_own);
    assert_eq!(ticket.commitments.len(), 1);
    assert_eq!(
        ticket.commitments[0].reward_address,
        Address::p2pkh(reward_hash, Network::Mainnet).encode()
    );
    assert!(!ticket.commitments[0].reward_is_own);
    assert_eq!(ticket.commitments[0].committed_amount, commit_amount);
    assert_eq!(ticket.commitments[0].fee_limits, 0x5858);

    // Tampering with change ownership must fail with ScriptMismatch.
    let mut spoofed_change = req.clone();
    spoofed_change.outputs[2].pk_script =
        stake_p2pkh_script(StakeTag::SstxChange, &[0x99; 20]).to_vec();
    assert_eq!(
        spoofed_change.review_owned(&secp, &acct_pub),
        Err(Error::ScriptMismatch)
    );
    assert_eq!(
        sign_request(&secp, &m, &spoofed_change),
        Err(Error::ScriptMismatch)
    );

    // Tampering with commitment amount beyond input contribution must fail with
    // the exact commitment-matching rule.
    let mut bad_commit = req.clone();
    bad_commit.outputs[1].pk_script =
        build_sstx_commitment_script(AddressKind::P2pkh, &reward_hash, commit_amount + 1, 0)
            .unwrap()
            .to_vec();
    assert_eq!(
        bad_commit.validate(),
        Err(Error::InvalidRequest(
            "SStx commitment amount must equal input minus change"
        ))
    );

    // Under-committed SStx (commit < input - change) must fail consensus check.
    let mut under_commit = req.clone();
    under_commit.outputs[1].pk_script =
        build_sstx_commitment_script(AddressKind::P2pkh, &reward_hash, commit_amount - 1, 0)
            .unwrap()
            .to_vec();
    assert_eq!(
        under_commit.validate(),
        Err(Error::InvalidRequest(
            "SStx commitment amount must equal input minus change"
        ))
    );

    // Zero commitment amount (while total outputs stay <= total inputs so the
    // negative-fee gate does not mask validate_sstx_structure) must fail on
    // commit.amount <= 0.
    let mut zero_commit_amount = req.clone();
    zero_commit_amount.outputs[1].pk_script =
        build_sstx_commitment_script(AddressKind::P2pkh, &reward_hash, 0, 0)
            .unwrap()
            .to_vec();
    assert_eq!(
        zero_commit_amount.validate(),
        Err(Error::InvalidRequest("SStx commitment amount out of range"))
    );

    // Zero input contribution (`change_out.value == value_in`) in a 2-input SStx
    // where input 1 covers the ticket price (so negative-fee does not fire) must
    // fail specifically on `contrib <= 0`.
    let in1_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 1).unwrap();
    let in1_script = p2pkh_script(&hash160(&in1_pk)).to_vec();
    let (prev_hash_1, prev_prefix_1) = funding_for(input_val, &in1_script);
    let zero_contrib = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![
            req.inputs[0].clone(),
            InputMeta {
                prev_hash: prev_hash_1,
                prev_index: 0,
                tree: 0,
                sequence: MAX_TX_IN_SEQUENCE,
                value_in: input_val,
                branch: BRANCH_EXTERNAL,
                index: 1,
                prev_script: in1_script,
                prev_tx_prefix: Some(prev_prefix_1),
            },
        ],
        outputs: vec![
            req.outputs[0].clone(), // 60 DCR voting output
            build_sstx_commitment_script(AddressKind::P2pkh, &reward_hash, 1, 0)
                .map(|s| OutputMeta {
                    value: 0,
                    version: 0,
                    pk_script: s.to_vec(),
                    is_change: false,
                    branch: None,
                    index: None,
                })
                .unwrap(),
            OutputMeta {
                value: input_val, // leaves contrib == 0 for input 0
                version: 0,
                pk_script: req.outputs[2].pk_script.clone(),
                is_change: true,
                branch: Some(BRANCH_INTERNAL),
                index: Some(4),
            },
            req.outputs[1].clone(),
            req.outputs[2].clone(),
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: Some(Network::Mainnet.airgap_id()),
    };
    assert_eq!(
        zero_contrib.validate(),
        Err(Error::InvalidRequest(
            "SStx change output must leave a positive input contribution"
        ))
    );

    // ReviewSummary::inputs reports the proven input address & value.
    assert_eq!(
        summary.inputs,
        vec![(
            Address::from_pubkey(&in_pk, Network::Mainnet).encode(),
            input_val
        )]
    );

    let signed = sign_request(&secp, &m, &req).unwrap();
    verify_signed_p2pkh_inputs(&secp, &signed, &[in_script]);
}

#[test]
fn spending_mature_stake_tree_outputs_and_refusing_op_sstx() {
    let secp = Secp256k1::new();
    let m = master_for(Network::Mainnet);
    let acct = m.account_key(&secp, 0).unwrap();
    let acct_pub = acct.neuter(&secp);
    let pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 7).unwrap();
    let h = hash160(&pk);

    for tag in [StakeTag::SstxChange, StakeTag::Ssgen, StakeTag::Ssrtx] {
        let prev_script = stake_p2pkh_script(tag, &h).to_vec();
        let (prev_hash, prev_prefix) = funding_for(1_000_000, &prev_script);
        let req = SignRequest {
            format_version: FORMAT_VERSION,
            tx_version: 1,
            account: 0,
            lock_time: 0,
            expiry: 0,
            inputs: vec![InputMeta {
                prev_hash,
                prev_index: 0,
                tree: 1,
                sequence: MAX_TX_IN_SEQUENCE,
                value_in: 1_000_000,
                branch: BRANCH_INTERNAL,
                index: 7,
                prev_script: prev_script.clone(),
                prev_tx_prefix: Some(prev_prefix),
            }],
            outputs: vec![OutputMeta {
                value: 995_000,
                version: 0,
                pk_script: p2pkh_script(&[0x33; 20]).to_vec(),
                is_change: false,
                branch: None,
                index: None,
            }],
            account_fp: Some(acct_pub.fingerprint()),
            network: None,
        };
        let summary = req.review_owned(&secp, &acct_pub).unwrap();
        assert_eq!(summary.tx_kind, TxKind::Regular);
        assert_eq!(
            summary.inputs,
            vec![(
                Address::from_pubkey(&pk, Network::Mainnet).encode(),
                1_000_000
            )]
        );
        let signed = sign_request(&secp, &m, &req).unwrap();
        verify_signed_p2pkh_inputs(&secp, &signed, &[prev_script]);
    }

    // Spending OP_SSTX directly must be refused.
    let sstx_script = stake_p2pkh_script(StakeTag::Sstx, &h).to_vec();
    let (prev_hash, prev_prefix) = funding_for(1_000_000, &sstx_script);
    let bad_req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 1,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: 1_000_000,
            branch: BRANCH_INTERNAL,
            index: 7,
            prev_script: sstx_script,
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![OutputMeta {
            value: 995_000,
            version: 0,
            pk_script: p2pkh_script(&[0x33; 20]).to_vec(),
            is_change: false,
            branch: None,
            index: None,
        }],
        account_fp: None,
        network: None,
    };
    assert_eq!(
        bad_req.validate(),
        Err(Error::InvalidRequest(
            "OP_SSTX inputs require a vote or revocation"
        ))
    );
}

#[test]
fn sstx_proves_owned_reward_commitment_and_solo_voting_output() {
    let secp = Secp256k1::new();
    let m = master_for(Network::Mainnet);
    let acct_pub = m.account_key(&secp, 0).unwrap().neuter(&secp);

    let in_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let in_script = p2pkh_script(&hash160(&in_pk)).to_vec();
    let vote_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 5).unwrap();
    let vote_hash = hash160(&vote_pk);
    let reward_pk = acct_pub.pubkey_at(&secp, BRANCH_EXTERNAL, 6).unwrap();
    let reward_hash = hash160(&reward_pk);
    let change_pk = acct_pub.pubkey_at(&secp, BRANCH_INTERNAL, 2).unwrap();
    let change_hash = hash160(&change_pk);

    let input_val = 10_000_000_000i64;
    let ticket_price = 6_000_000_000i64;
    let fee = 50_000i64;
    let change_val = input_val - ticket_price - fee;
    let commit_amount = input_val - change_val;
    let (prev_hash, prev_prefix) = funding_for(input_val, &in_script);

    let req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 0,
        lock_time: 0,
        expiry: 0,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: input_val,
            branch: BRANCH_EXTERNAL,
            index: 0,
            prev_script: in_script.clone(),
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![
            OutputMeta {
                value: ticket_price,
                version: 0,
                pk_script: stake_p2pkh_script(StakeTag::Sstx, &vote_hash).to_vec(),
                is_change: true,
                branch: Some(BRANCH_EXTERNAL),
                index: Some(5),
            },
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: build_sstx_commitment_script(
                    AddressKind::P2pkh,
                    &reward_hash,
                    commit_amount,
                    0x5758,
                )
                .unwrap()
                .to_vec(),
                is_change: true,
                branch: Some(BRANCH_EXTERNAL),
                index: Some(6),
            },
            OutputMeta {
                value: change_val,
                version: 0,
                pk_script: stake_p2pkh_script(StakeTag::SstxChange, &change_hash).to_vec(),
                is_change: true,
                branch: Some(BRANCH_INTERNAL),
                index: Some(2),
            },
        ],
        account_fp: Some(acct_pub.fingerprint()),
        network: Some(Network::Mainnet.airgap_id()),
    };

    // Roundtrip through CBOR preserves paths on voting and commitment outputs.
    let decoded = decode_sign_request(&encode_sign_request(&req).unwrap()).unwrap();
    let summary = decoded.review_owned(&secp, &acct_pub).unwrap();
    let ticket = summary.ticket.as_ref().expect("ticket details");
    assert!(ticket.voting_is_own);
    assert!(ticket.commitments[0].reward_is_own);
    let signed = sign_request(&secp, &m, &decoded).unwrap();
    verify_signed_p2pkh_inputs(&secp, &signed, &[in_script]);

    // Compromised companion spoofs reward hash while keeping is_change = true:
    // both review_owned and sign_request refuse with ScriptMismatch.
    let mut spoofed_reward = req.clone();
    spoofed_reward.outputs[1].pk_script =
        build_sstx_commitment_script(AddressKind::P2pkh, &[0x99; 20], commit_amount, 0x5758)
            .unwrap()
            .to_vec();
    assert_eq!(
        spoofed_reward.review_owned(&secp, &acct_pub),
        Err(Error::ScriptMismatch)
    );
    assert_eq!(
        spoofed_reward.check_owned_inputs(&secp, &acct_pub),
        Err(Error::ScriptMismatch)
    );
    assert_eq!(
        sign_request(&secp, &m, &spoofed_reward),
        Err(Error::ScriptMismatch)
    );

    // Spoofed voting output with is_change = true: refused on both paths.
    let mut spoofed_vote = req.clone();
    spoofed_vote.outputs[0].pk_script = stake_p2pkh_script(StakeTag::Sstx, &[0x88; 20]).to_vec();
    assert_eq!(
        spoofed_vote.review_owned(&secp, &acct_pub),
        Err(Error::ScriptMismatch)
    );
    assert_eq!(
        sign_request(&secp, &m, &spoofed_vote),
        Err(Error::ScriptMismatch)
    );

    // P2SH voting or P2SH commitment marked is_change = true is rejected by validate.
    let mut p2sh_vote = req.clone();
    p2sh_vote.outputs[0].pk_script = stake_p2sh_script(StakeTag::Sstx, &[0x77; 20]).to_vec();
    assert_eq!(
        p2sh_vote.validate(),
        Err(Error::InvalidRequest(
            "proven SStx voting output must be P2PKH"
        ))
    );
    let mut p2sh_commit = req;
    p2sh_commit.outputs[1].pk_script =
        build_sstx_commitment_script(AddressKind::P2sh, &[0x77; 20], commit_amount, 0x5758)
            .unwrap()
            .to_vec();
    assert_eq!(
        p2sh_commit.validate(),
        Err(Error::InvalidRequest(
            "proven SStx commitment output must be P2PKH"
        ))
    );
}

#[test]
fn airgap_message_sign_request_roundtrip_and_signing() {
    let secp = Secp256k1::new();
    for (net, account) in [(Network::Mainnet, 0u32), (Network::Testnet, 3u32)] {
        let m = master_for(net);
        let acct_pub = m.account_key(&secp, account).unwrap().neuter(&secp);
        let req = MessageSignRequest {
            format_version: MESSAGE_FORMAT_VERSION,
            network: net.airgap_id(),
            account,
            branch: BRANCH_EXTERNAL,
            index: 12,
            message: b"Keystone 3 Pro + Decred Koban!".to_vec(),
            account_fp: Some(acct_pub.fingerprint()),
        };

        let bytes = encode_message_sign_request(&req).unwrap();
        let decoded = decode_message_sign_request(&bytes).unwrap();
        assert_eq!(decoded, req);

        // Trailing bytes refused.
        let mut padded = bytes.clone();
        padded.push(0x00);
        assert!(matches!(
            decode_message_sign_request(&padded),
            Err(Error::InvalidRequest(_))
        ));

        let review = decoded.review_owned(&secp, &acct_pub).unwrap();
        let sig = sign_message_request(&secp, &m, &decoded).unwrap();
        let addr = Address::decode_for(&review.address, net).unwrap();
        assert!(verify_message(&secp, &addr, &req.message, &sig).unwrap());
    }
}

#[test]
fn review_owned_rejects_wrong_account_key_depth_or_child_number() {
    let secp = Secp256k1::new();
    let m = master_for(Network::Mainnet);
    let acct0 = m.account_key(&secp, 0).unwrap().neuter(&secp);
    let acct1 = m.account_key(&secp, 1).unwrap().neuter(&secp);
    let master_pub = m.neuter(&secp);
    let branch_pub = acct0.derive_child(&secp, BRANCH_EXTERNAL).unwrap();

    // MessageSignRequest targeting account 1 without account_fp:
    let msg_req = MessageSignRequest {
        format_version: MESSAGE_FORMAT_VERSION,
        network: Network::Mainnet.airgap_id(),
        account: 1,
        branch: BRANCH_EXTERNAL,
        index: 0,
        message: b"account binding check".to_vec(),
        account_fp: None,
    };
    assert_eq!(
        msg_req.review_owned(&secp, &acct0),
        Err(Error::AccountMismatch)
    );
    assert!(matches!(
        msg_req.review_owned(&secp, &master_pub),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        msg_req.review_owned(&secp, &branch_pub),
        Err(Error::InvalidRequest(_))
    ));
    assert!(msg_req.review_owned(&secp, &acct1).is_ok());

    // SignRequest targeting account 1 without account_fp:
    let pk1 = acct1.pubkey_at(&secp, BRANCH_EXTERNAL, 0).unwrap();
    let script1 = p2pkh_script(&hash160(&pk1)).to_vec();
    let (prev_hash, prev_prefix) = funding_for(500_000, &script1);
    let tx_req = SignRequest {
        format_version: FORMAT_VERSION,
        tx_version: 1,
        account: 1,
        lock_time: 0,
        expiry: 0,
        inputs: vec![InputMeta {
            prev_hash,
            prev_index: 0,
            tree: 0,
            sequence: MAX_TX_IN_SEQUENCE,
            value_in: 500_000,
            branch: BRANCH_EXTERNAL,
            index: 0,
            prev_script: script1,
            prev_tx_prefix: Some(prev_prefix),
        }],
        outputs: vec![OutputMeta {
            value: 495_000,
            version: 0,
            pk_script: p2pkh_script(&[0x55; 20]).to_vec(),
            is_change: false,
            branch: None,
            index: None,
        }],
        account_fp: None,
        network: None,
    };
    assert_eq!(
        tx_req.review_owned(&secp, &acct0),
        Err(Error::AccountMismatch)
    );
    assert_eq!(
        tx_req.check_owned_inputs(&secp, &acct0),
        Err(Error::AccountMismatch)
    );
    assert!(matches!(
        tx_req.review_owned(&secp, &master_pub),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        tx_req.review_owned(&secp, &branch_pub),
        Err(Error::InvalidRequest(_))
    ));
    assert!(tx_req.review_owned(&secp, &acct1).is_ok());

    // Passing a non-master (depth != 0) ExtPrivKey to sign_message_request or
    // sign_request must be rejected even when account_fp is None.
    let acct0_priv = m.account_key(&secp, 0).unwrap();
    let branch_priv = acct0_priv.derive_child(&secp, BRANCH_EXTERNAL).unwrap();
    assert_eq!(
        sign_message_request(&secp, &acct0_priv, &msg_req),
        Err(Error::InvalidRequest(
            "expected a BIP32 master extended private key (depth 0)"
        ))
    );
    assert_eq!(
        sign_message_request(&secp, &branch_priv, &msg_req),
        Err(Error::InvalidRequest(
            "expected a BIP32 master extended private key (depth 0)"
        ))
    );
    assert_eq!(
        sign_request(&secp, &acct0_priv, &tx_req),
        Err(Error::InvalidRequest(
            "expected a BIP32 master extended private key (depth 0)"
        ))
    );
}

#[test]
fn message_sign_request_refuses_each_validation_and_decode_rule_by_name() {
    let secp = Secp256k1::new();
    let m = master_for(Network::Mainnet);
    let acct0 = m.account_key(&secp, 0).unwrap().neuter(&secp);
    let acct1 = m.account_key(&secp, 1).unwrap().neuter(&secp);

    let valid = || MessageSignRequest {
        format_version: MESSAGE_FORMAT_VERSION,
        network: Network::Mainnet.airgap_id(),
        account: 0,
        branch: BRANCH_EXTERNAL,
        index: 0,
        message: b"hello".to_vec(),
        account_fp: Some(acct0.fingerprint()),
    };
    valid().validate().unwrap();

    let mut bad = valid();
    bad.format_version = 2;
    assert_eq!(bad.validate(), Err(Error::UnsupportedVersion));
    assert_eq!(
        decode_message_sign_request(&encode_message_sign_request(&bad).unwrap()),
        Err(Error::UnsupportedVersion)
    );

    // Incompatible schema with unknown version must still report UnsupportedVersion.
    let v2_incompatible = [0x82, 0x02, 0x64, b'v', b'2', b'o', b'k'];
    assert_eq!(
        decode_message_sign_request(&v2_incompatible),
        Err(Error::UnsupportedVersion)
    );

    let mut bad = valid();
    bad.network = 99;
    assert_eq!(
        bad.validate(),
        Err(Error::InvalidRequest("unsupported Decred network"))
    );

    let mut bad = valid();
    bad.account = dcr_rs::hd::HARDENED;
    assert_eq!(
        bad.validate(),
        Err(Error::InvalidRequest("hardened account number"))
    );

    let mut bad = valid();
    bad.branch = 2;
    assert_eq!(
        bad.validate(),
        Err(Error::InvalidRequest("unknown derivation branch"))
    );

    let mut bad = valid();
    bad.index = dcr_rs::hd::HARDENED;
    assert_eq!(
        bad.validate(),
        Err(Error::InvalidRequest("hardened address index"))
    );

    // Exact MAX_MESSAGE_BYTES is accepted; +1 is refused.
    let mut max_ok = valid();
    max_ok.message = vec![b'x'; MAX_MESSAGE_BYTES];
    max_ok.validate().unwrap();
    let max_bytes = encode_message_sign_request(&max_ok).unwrap();
    assert_eq!(decode_message_sign_request(&max_bytes).unwrap(), max_ok);

    let mut over_msg = valid();
    over_msg.message = vec![b'x'; MAX_MESSAGE_BYTES + 1];
    assert_eq!(
        over_msg.validate(),
        Err(Error::InvalidRequest("message exceeds size limit"))
    );
    assert_eq!(
        decode_message_sign_request(&encode_message_sign_request(&over_msg).unwrap()),
        Err(Error::InvalidRequest("message exceeds size limit"))
    );

    // Outer decode size gate (> MAX_MESSAGE_BYTES + 256).
    let oversized = vec![0x00; MAX_MESSAGE_BYTES + 257];
    assert_eq!(
        decode_message_sign_request(&oversized),
        Err(Error::InvalidRequest("message sign request too large"))
    );

    // Deeply nested unknown trailing field in MessageSignRequest is refused.
    let mut base = encode_message_sign_request(&valid()).unwrap();
    assert_eq!(base[0], 0x87);
    base[0] = 0x88;
    base.extend_from_slice(&[0x9f; 16]);
    base.extend_from_slice(&[0xff; 16]);
    assert_eq!(decode_message_sign_request(&base), Err(Error::Parse));

    // sign_message_request enforces account_fp mismatch and network mismatch.
    let mut wrong_fp = valid();
    wrong_fp.account_fp = Some(acct1.fingerprint());
    assert_eq!(
        sign_message_request(&secp, &m, &wrong_fp),
        Err(Error::AccountMismatch)
    );
    let mut wrong_net = valid();
    wrong_net.network = Network::Testnet.airgap_id();
    assert_eq!(
        sign_message_request(&secp, &m, &wrong_net),
        Err(Error::InvalidRequest(
            "request network does not match master key network"
        ))
    );
}
