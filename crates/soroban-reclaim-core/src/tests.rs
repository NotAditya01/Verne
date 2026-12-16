extern crate std;

use k256::ecdsa::SigningKey;
use soroban_sdk::{testutils::Ledger, vec};
use std::{format, string::String};

use super::*;
use VerifierError::*;

fn hex<const N: usize>(encoded: &str) -> [u8; N] {
    let encoded = encoded.strip_prefix("0x").unwrap();
    assert_eq!(encoded.len(), N * 2);
    core::array::from_fn(|index| {
        u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16).unwrap()
    })
}

fn fixture(
    env: &Env,
) -> (
    ReclaimProof,
    ExpectedTransferClaim,
    BytesN<20>,
    serde_json::Value,
) {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/synthetic_wise_proof.json")).unwrap();
    let info = &fixture["claim_info"];
    let signed = &fixture["signed_claim"];
    let claim = &signed["claim"];
    let read = |section: &serde_json::Value, field| {
        Bytes::from_slice(env, section[field].as_str().unwrap().as_bytes())
    };
    let proof = ReclaimProof {
        claim_info: ClaimInfo {
            provider: read(info, "provider"),
            parameters: read(info, "parameters"),
            context: read(info, "context"),
        },
        signed_claim: SignedClaim {
            claim: CompleteClaimData {
                identifier: BytesN::from_array(env, &hex(claim["identifier"].as_str().unwrap())),
                owner: read(claim, "owner"),
                timestamp_s: claim["timestamp_s"].as_u64().unwrap(),
                epoch: claim["epoch"].as_u64().unwrap() as u32,
            },
            signature: BytesN::from_array(env, &hex(signed["signature"].as_str().unwrap())),
        },
    };
    env.ledger()
        .set_timestamp(proof.signed_claim.claim.timestamp_s + 10);
    let expected = ExpectedTransferClaim {
        rail: symbol_short!("WISE"),
        expected_recipient: Bytes::from_slice(env, b"7993919"),
        expected_currency: Bytes::from_slice(env, b"EUR"),
        expected_reference: Bytes::from_slice(env, b"ORD-1"),
        min_fiat_cents: 4650,
        min_timestamp_s: proof.signed_claim.claim.timestamp_s,
    };
    let witness = BytesN::from_array(
        env,
        &hex(fixture["recovered_witness_address"].as_str().unwrap()),
    );
    (proof, expected, witness, fixture)
}

fn replace(env: &Env, bytes: &Bytes, old: &str, new: &str) -> Bytes {
    let raw: std::vec::Vec<u8> = bytes.iter().collect();
    let raw = String::from_utf8(raw).unwrap();
    assert!(raw.contains(old));
    Bytes::from_slice(env, raw.replacen(old, new, 1).as_bytes())
}

fn resign(env: &Env, proof: &mut ReclaimProof) {
    // Fixed test key used by the independently generated ethers fixture.
    let key = SigningKey::from_slice(&[1; 32]).unwrap();
    proof.signed_claim.claim.identifier = eip191::identifier(env, &proof.claim_info);
    let data = eip191::sign_data(env, &proof.signed_claim.claim).unwrap();
    let digest = eip191::eip191_digest(env, &data).to_array();
    let (signature, recovery_id) = key.sign_prehash_recoverable(&digest).unwrap();
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery_id.to_byte() + 27;
    proof.signed_claim.signature = BytesN::from_array(env, &bytes);
}

#[test]
fn test_golden_vector_byte_for_byte() {
    let env = Env::default();
    let (proof, expected, witness, fixture) = fixture(&env);
    let identifier = eip191::identifier(&env, &proof.claim_info);
    assert_eq!(
        identifier.to_array(),
        hex(fixture["expected_identifier_hex"].as_str().unwrap())
    );
    let data = eip191::sign_data(&env, &proof.signed_claim.claim).unwrap();
    assert_eq!(
        data,
        Bytes::from_slice(
            &env,
            fixture["expected_sign_data_utf8"]
                .as_str()
                .unwrap()
                .as_bytes()
        )
    );
    assert_eq!(
        eip191::eip191_digest(&env, &data).to_array(),
        hex(fixture["expected_eip191_digest_hex"].as_str().unwrap())
    );
    assert_eq!(
        eip191::recover_witness(&env, &proof.signed_claim),
        Ok(witness.clone())
    );
    let transfer = verify_transfer(&env, &proof, &expected, &vec![&env, witness], 1800).unwrap();
    assert_eq!(transfer.paid_fiat_cents, 4650);
    assert_eq!(transfer.fiat_tx_id, Bytes::from_slice(&env, b"15574445"));
}

#[test]
fn tampered_byte_and_recomputed_identifier() {
    let env = Env::default();
    let (mut proof, expected, witness, _) = fixture(&env);
    let witnesses = vec![&env, witness];
    proof.claim_info.context = replace(&env, &proof.claim_info.context, "46.5", "96.5");
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &witnesses, 1800),
        Err(IdentifierMismatch)
    );
    proof.signed_claim.claim.identifier = eip191::identifier(&env, &proof.claim_info);
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &witnesses, 1800),
        Err(WitnessNotAuthorized)
    );
}

#[test]
fn wrong_witness() {
    let env = Env::default();
    let (proof, expected, _, _) = fixture(&env);
    let witnesses = vec![&env, BytesN::from_array(&env, &[0; 20])];
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &witnesses, 1800),
        Err(WitnessNotAuthorized)
    );
}

#[test]
fn bad_recovery_id_and_high_s() {
    let env = Env::default();
    let (mut proof, expected, witness, _) = fixture(&env);
    let witnesses = vec![&env, witness];
    let mut signature = proof.signed_claim.signature.to_array();
    signature[64] = 29;
    proof.signed_claim.signature = BytesN::from_array(&env, &signature);
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &witnesses, 1800),
        Err(InvalidRecoveryId)
    );
    signature[64] = 27;
    signature[32..64].fill(0xff);
    proof.signed_claim.signature = BytesN::from_array(&env, &signature);
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &witnesses, 1800),
        Err(HighSSignature)
    );
}

fn rejected_field(old: &str, new: &str, error: VerifierError) {
    let env = Env::default();
    let (mut proof, expected, witness, _) = fixture(&env);
    proof.claim_info.context = replace(&env, &proof.claim_info.context, old, new);
    resign(&env, &mut proof);
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &vec![&env, witness], 1800),
        Err(error)
    );
}

#[test]
fn wrong_recipient() {
    rejected_field("7993919", "8888888", RecipientMismatch);
}

#[test]
fn wrong_amount_and_currency() {
    rejected_field("46.5", "46.49", InsufficientFiatAmount);
    rejected_field("EUR", "GBP", CurrencyMismatch);
}

#[test]
fn transfer_not_sent() {
    rejected_field("outgoing_payment_sent", "processing", TransferNotSent);
}

#[test]
fn wrong_reference_or_transfer_id() {
    rejected_field("ORD-1", "ORD-2", ReferenceMismatch);
    rejected_field("15574445", "15574446", TransferIdUrlMismatch);
}

#[test]
fn url_spoof_and_extra_query() {
    let env = Env::default();
    let (proof, expected, witness, _) = fixture(&env);
    let witnesses = vec![&env, witness];
    for (original, spoof) in [
        ("wise-sandbox.com", "wise-sandbox.com.invalid"),
        ("15574445", "15574445?x=1"),
    ] {
        let mut proof = proof.clone();
        proof.claim_info.parameters = replace(&env, &proof.claim_info.parameters, original, spoof);
        resign(&env, &mut proof);
        assert_eq!(
            verify_transfer(&env, &proof, &expected, &witnesses, 1800),
            Err(InvalidProviderUrl)
        );
    }
}

#[test]
fn escaped_context_injection_and_duplicate_keys() {
    rejected_field(
        "synthetic",
        r#"synthetic\",\"extractedParameters\":{\"amount\":\"99999\"}"#,
        MalformedClaimPayload,
    );
    rejected_field(
        r#""amount":"46.5""#,
        r#""amount":"46.5","amount":"99""#,
        MalformedClaimPayload,
    );
}

#[test]
fn altered_extraction_policy() {
    let env = Env::default();
    let (mut proof, expected, witness, _) = fixture(&env);
    proof.claim_info.parameters =
        replace(&env, &proof.claim_info.parameters, "?<amount>", "?<other>");
    resign(&env, &mut proof);
    assert_eq!(
        verify_transfer(&env, &proof, &expected, &vec![&env, witness], 1800),
        Err(MalformedClaimPayload)
    );
}

#[test]
fn wise_json_numbers_and_escaped_quote() {
    let env = Env::default();
    let fields = r#""id":15574445,"targetAccount":7993919,"targetValue":46.5,"targetCurrency":"EUR","status":"outgoing_payment_sent","reference":"ORD-1""#;
    let raw = format!(r#"{{"note":"\"id\":1","meta":{{"id":42}},{fields}}}"#);
    let parsed = parser::parse_wise_transfer(&Bytes::from_slice(&env, raw.as_bytes())).unwrap();
    assert_eq!(parsed.id, Bytes::from_slice(&env, b"15574445"));
    assert_eq!(parsed.paid_fiat_cents, 4650);
    for (value, expected) in [("46", 4600), ("46.5", 4650), ("46.50", 4650)] {
        assert_eq!(
            parser::parse_fiat_cents(&Bytes::from_slice(&env, value.as_bytes())),
            Ok(expected)
        );
    }
    for value in [
        "",
        "-1",
        ".5",
        "46.",
        "46.500",
        "1e2",
        "170141183460469231731687303715884105728",
    ] {
        assert_eq!(
            parser::parse_fiat_cents(&Bytes::from_slice(&env, value.as_bytes())),
            Err(MalformedClaimPayload)
        );
    }
}
