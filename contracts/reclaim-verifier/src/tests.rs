use soroban_reclaim_core::{ClaimInfo, CompleteClaimData, SignedClaim, VerifierError};
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, Ledger},
    vec, Bytes,
};

use super::*;

fn proof_from_fixture(env: &Env, raw: &str) -> (ReclaimProof, BytesN<20>) {
    fn hex<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        let encoded = value.as_str().unwrap().strip_prefix("0x").unwrap();
        assert_eq!(encoded.len(), N * 2);
        core::array::from_fn(|index| {
            u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16).unwrap()
        })
    }
    let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();
    let info = &fixture["claim_info"];
    let signed = &fixture["signed_claim"];
    let claim = &signed["claim"];
    let bytes =
        |value: &serde_json::Value| Bytes::from_slice(env, value.as_str().unwrap().as_bytes());
    let proof = ReclaimProof {
        claim_info: ClaimInfo {
            provider: bytes(&info["provider"]),
            parameters: bytes(&info["parameters"]),
            context: bytes(&info["context"]),
        },
        signed_claim: SignedClaim {
            claim: CompleteClaimData {
                identifier: BytesN::from_array(env, &hex(&claim["identifier"])),
                owner: bytes(&claim["owner"]),
                timestamp_s: claim["timestamp_s"].as_u64().unwrap(),
                epoch: claim["epoch"].as_u64().unwrap() as u32,
            },
            signature: BytesN::from_array(env, &hex(&signed["signature"])),
        },
    };
    (
        proof,
        BytesN::from_array(env, &hex(&fixture["recovered_witness_address"])),
    )
}

fn setup(
    env: &Env,
) -> (
    Address,
    Address,
    ReclaimProof,
    ExpectedTransferClaim,
    BytesN<20>,
) {
    let (proof, witness) = proof_from_fixture(
        env,
        include_str!("../../../crates/soroban-reclaim-core/fixtures/synthetic_wise_proof.json"),
    );
    env.mock_all_auths();
    env.ledger()
        .set_timestamp(proof.signed_claim.claim.timestamp_s + 10);
    let admin = Address::generate(env);
    let escrow = Address::generate(env);
    let id = env.register(ReclaimVerifierContract, (&admin,));
    let client = ReclaimVerifierContractClient::new(env, &id);
    client.initialize(&admin, &vec![env, witness.clone()], &1800);
    client.set_authorized_escrow(&escrow);
    let expected = ExpectedTransferClaim {
        rail: symbol_short!("WISE"),
        expected_recipient: Bytes::from_slice(env, b"7993919"),
        min_fiat_cents: 4650,
        expected_currency: Bytes::from_slice(env, b"EUR"),
        expected_reference: Bytes::from_slice(env, b"ORD-1"),
        min_timestamp_s: proof.signed_claim.claim.timestamp_s,
    };
    (id, escrow, proof, expected, witness)
}

#[test]
fn stores_both_nullifiers_and_rejects_exact_replay() {
    let env = Env::new_with_config(soroban_sdk::testutils::EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let (id, escrow, proof, expected, _) = setup(&env);
    let client = ReclaimVerifierContractClient::new(&env, &id);
    let verified = client.verify_proof_view(&proof, &expected);
    assert!(!client.is_claim_used(&verified.claim_id));
    assert!(!client.is_fiat_tx_used(&verified.rail_tx_nullifier));
    assert_eq!(
        client.verify_and_consume(&escrow, &proof, &expected),
        verified
    );
    assert!(client.is_claim_used(&verified.claim_id));
    assert!(client.is_fiat_tx_used(&verified.rail_tx_nullifier));
    assert_eq!(
        client.try_verify_and_consume(&escrow, &proof, &expected),
        Err(Ok(VerifierError::ClaimAlreadyUsed))
    );
}

#[test]
fn rejects_reproved_transfer_without_consuming_second_claim() {
    let env = Env::new_with_config(soroban_sdk::testutils::EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let (id, escrow, proof, expected, _) = setup(&env);
    let client = ReclaimVerifierContractClient::new(&env, &id);
    let (second, _) = proof_from_fixture(
        &env,
        include_str!("../../../crates/soroban-reclaim-core/fixtures/synthetic_wise_reproof.json"),
    );
    let first = client.verify_and_consume(&escrow, &proof, &expected);
    let second_view = client.verify_proof_view(&second, &expected);
    assert_ne!(first.claim_id, second_view.claim_id);
    assert_eq!(first.rail_tx_nullifier, second_view.rail_tx_nullifier);
    assert_eq!(
        client.try_verify_and_consume(&escrow, &second, &expected),
        Err(Ok(VerifierError::FiatTransferAlreadyUsed))
    );
    assert!(!client.is_claim_used(&second_view.claim_id));
}

#[test]
fn only_configured_escrow_can_consume_and_registry_controls_witnesses() {
    let env = Env::new_with_config(soroban_sdk::testutils::EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let (id, escrow, proof, expected, witness) = setup(&env);
    let client = ReclaimVerifierContractClient::new(&env, &id);
    assert_eq!(
        client.try_verify_and_consume(&Address::generate(&env), &proof, &expected),
        Err(Ok(VerifierError::Unauthorized))
    );
    client.remove_witness(&witness);
    assert_eq!(
        client.try_verify_proof_view(&proof, &expected),
        Err(Ok(VerifierError::WitnessNotAuthorized))
    );
    client.add_witness(&witness);
    assert_eq!(
        client
            .verify_and_consume(&escrow, &proof, &expected)
            .witness,
        witness
    );
}
