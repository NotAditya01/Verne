use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger};

use super::*;

const USDC: i128 = 10_000_000;

struct Fixture {
    env: Env,
    policy: Address,
    escrow: Address,
    buyer: Address,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let escrow = Address::generate(&env);
        let buyer = Address::generate(&env);
        let policy = env.register(CompliancePolicyContract, (&admin,));
        CompliancePolicyContractClient::new(&env, &policy).initialize(&admin, &escrow);
        Self {
            env,
            policy,
            escrow,
            buyer,
        }
    }

    fn client(&self) -> CompliancePolicyContractClient<'_> {
        CompliancePolicyContractClient::new(&self.env, &self.policy)
    }

    fn claim(&self, byte: u8) -> BytesN<32> {
        BytesN::from_array(&self.env, &[byte; 32])
    }
}

#[test]
fn denylist_applies_to_precheck_and_settlement() {
    let f = Fixture::new();
    let client = f.client();
    client.set_denylisted(&f.buyer, &true);
    assert!(client.is_denylisted(&f.buyer));
    assert_eq!(
        client.try_pre_check_intent(&f.escrow, &f.buyer, &USDC),
        Err(Ok(ComplianceError::DenylistedAddress))
    );
    assert_eq!(
        client.try_record_settlement(&f.escrow, &f.buyer, &USDC, &f.claim(1), &None),
        Err(Ok(ComplianceError::DenylistedAddress))
    );
    client.set_denylisted(&f.buyer, &false);
    assert!(!client.is_denylisted(&f.buyer));
    client.pre_check_intent(&f.escrow, &f.buyer, &USDC);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 100 * USDC);
}

#[test]
fn tier_limits_apply_at_exact_boundaries() {
    let f = Fixture::new();
    let client = f.client();
    assert_eq!(
        client.try_pre_check_intent(&f.escrow, &f.buyer, &(100 * USDC + 1)),
        Err(Ok(ComplianceError::VolumeCapExceeded))
    );
    client.record_settlement(&f.escrow, &f.buyer, &(100 * USDC), &f.claim(1), &None);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 0);
    client.set_user_tier(&f.buyer, &KycTier::Tier1);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 400 * USDC);
    assert_eq!(
        client.try_record_settlement(&f.escrow, &f.buyer, &(400 * USDC + 1), &f.claim(2), &None),
        Err(Ok(ComplianceError::VolumeCapExceeded))
    );
    client.record_settlement(&f.escrow, &f.buyer, &(400 * USDC), &f.claim(2), &None);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 0);
}

#[test]
fn midnight_rollover_keeps_previous_volume_and_then_decays() {
    let f = Fixture::new();
    let client = f.client();
    f.env.ledger().set_timestamp(WINDOW - 60);
    client.record_settlement(&f.escrow, &f.buyer, &(60 * USDC), &f.claim(1), &None);
    f.env.ledger().set_timestamp(WINDOW + 60);
    assert_eq!(
        client.try_pre_check_intent(&f.escrow, &f.buyer, &(50 * USDC)),
        Err(Ok(ComplianceError::VolumeCapExceeded))
    );
    f.env.ledger().set_timestamp(WINDOW + WINDOW / 2);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 70 * USDC);
    client.record_settlement(&f.escrow, &f.buyer, &(50 * USDC), &f.claim(2), &None);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 20 * USDC);
    f.env.ledger().set_timestamp(2 * WINDOW);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 50 * USDC);
    f.env.ledger().set_timestamp(3 * WINDOW);
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 100 * USDC);
}

#[test]
fn escrow_identity_and_auth_are_required_for_both_hooks() {
    let f = Fixture::new();
    let client = f.client();
    let other = Address::generate(&f.env);
    assert_eq!(
        client.try_pre_check_intent(&other, &f.buyer, &USDC),
        Err(Ok(ComplianceError::Unauthorized))
    );
    assert_eq!(
        client.try_record_settlement(&other, &f.buyer, &USDC, &f.claim(1), &None),
        Err(Ok(ComplianceError::Unauthorized))
    );
    f.env.mock_auths(&[]);
    assert!(client
        .try_pre_check_intent(&f.escrow, &f.buyer, &USDC)
        .is_err());
    assert!(client
        .try_record_settlement(&f.escrow, &f.buyer, &USDC, &f.claim(1), &None)
        .is_err());
    assert_eq!(client.get_remaining_24h_limit(&f.buyer), 100 * USDC);
}
