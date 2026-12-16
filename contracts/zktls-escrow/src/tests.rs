use compliance_policy::{CompliancePolicyContract, CompliancePolicyContractClient};
use reclaim_verifier::{ReclaimVerifierContract, ReclaimVerifierContractClient};
use soroban_reclaim_core::{ClaimInfo, CompleteClaimData, SignedClaim};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger},
    vec,
};

use super::*;

const USDC: i128 = 10_000_000;
const INITIAL: i128 = 200 * USDC;
const ORDER: i128 = 50 * USDC;

#[contract]
struct MockOracle;

#[contractimpl]
impl MockOracle {
    pub fn decimals() -> u32 {
        14
    }

    pub fn lastprice(env: Env, asset: Sep40Asset) -> Option<Sep40PriceData> {
        if matches!(asset, Sep40Asset::Other(symbol) if symbol == symbol_short!("EUR")) {
            env.storage().instance().get(&symbol_short!("price"))
        } else {
            None
        }
    }

    pub fn set_price(env: Env, price: i128, timestamp: u64) {
        env.storage().instance().set(
            &symbol_short!("price"),
            &Sep40PriceData { price, timestamp },
        );
    }
}

struct Fixture {
    env: Env,
    admin: Address,
    lp: Address,
    buyer: Address,
    submitter: Address,
    escrow: Address,
    compliance: Address,
    verifier: Address,
    oracle: Address,
    usdc: Address,
    proof: ReclaimProof,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.mock_all_auths();
        let (proof, witness) = fixture_proof(&env);
        env.ledger()
            .set_timestamp(proof.signed_claim.claim.timestamp_s + 10);
        let admin = Address::generate(&env);
        let lp = Address::generate(&env);
        let buyer = Address::generate(&env);
        let submitter = Address::generate(&env);
        let escrow = env.register(ZkTlsEscrowContract, (&admin,));
        let compliance = env.register(CompliancePolicyContract, (&admin,));
        let verifier = env.register(ReclaimVerifierContract, (&admin,));
        let oracle = env.register(MockOracle, ());
        let usdc = env
            .register_stellar_asset_contract_v2(admin.clone())
            .address();

        token::StellarAssetClient::new(&env, &usdc).mint(&lp, &(2 * INITIAL));
        MockOracleClient::new(&env, &oracle)
            .set_price(&108_000_000_000_000, &env.ledger().timestamp());
        let verifier_client = ReclaimVerifierContractClient::new(&env, &verifier);
        verifier_client.initialize(&admin, &vec![&env, witness], &1800);
        verifier_client.set_authorized_escrow(&escrow);
        CompliancePolicyContractClient::new(&env, &compliance).initialize(&admin, &escrow);
        ZkTlsEscrowContractClient::new(&env, &escrow).init(
            &admin,
            &usdc,
            &verifier,
            &compliance,
            &oracle,
        );
        Self {
            env,
            admin,
            lp,
            buyer,
            submitter,
            escrow,
            compliance,
            verifier,
            oracle,
            usdc,
            proof,
        }
    }

    fn client(&self) -> ZkTlsEscrowContractClient<'_> {
        ZkTlsEscrowContractClient::new(&self.env, &self.escrow)
    }

    fn token(&self) -> token::TokenClient<'_> {
        token::TokenClient::new(&self.env, &self.usdc)
    }

    fn compliance(&self) -> CompliancePolicyContractClient<'_> {
        CompliancePolicyContractClient::new(&self.env, &self.compliance)
    }

    fn create_offer(&self, currency: &[u8], symbol: Symbol, spread: u32, floor: i128) -> u64 {
        self.client().create_offer(
            &self.lp,
            &symbol_short!("WISE"),
            &Bytes::from_slice(&self.env, currency),
            &symbol,
            &Bytes::from_slice(&self.env, b"7993919"),
            &INITIAL,
            &spread,
            &floor,
            &1,
            &INITIAL,
        )
    }

    fn offer(&self) -> u64 {
        self.create_offer(b"EUR", symbol_short!("EUR"), 0, 0)
    }

    fn assert_conserved(&self, ids: &[u64]) {
        let liabilities: i128 = ids
            .iter()
            .map(|id| {
                let offer = self.client().get_offer(id);
                offer.available_usdc + offer.locked_usdc
            })
            .sum();
        assert_eq!(self.token().balance(&self.escrow), liabilities);
        assert_eq!(
            self.token().balance(&self.escrow)
                + self.token().balance(&self.lp)
                + self.token().balance(&self.buyer),
            2 * INITIAL,
        );
    }
}

fn fixture_proof(env: &Env) -> (ReclaimProof, BytesN<20>) {
    fn hex<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        let digits = value.as_str().unwrap().strip_prefix("0x").unwrap();
        assert_eq!(digits.len(), N * 2);
        core::array::from_fn(|index| {
            u8::from_str_radix(&digits[index * 2..index * 2 + 2], 16).unwrap()
        })
    }
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../crates/soroban-reclaim-core/fixtures/synthetic_wise_proof.json"
    ))
    .unwrap();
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

#[test]
fn settles_to_buyer_and_rejects_same_proof_on_both_orders() {
    let f = Fixture::new();
    let client = f.client();
    let offer = f.offer();
    f.assert_conserved(&[offer]);
    let first = client.reserve_intent(&f.buyer, &offer, &ORDER, &4650);
    assert_eq!(first.reference, Bytes::from_slice(&f.env, b"ORD-1"));
    assert_eq!(first.expected_fiat_cents, 4630);
    assert_eq!(client.get_offer(&offer).locked_usdc, ORDER);
    assert_eq!(
        client.get_active_buyer_intent(&f.buyer),
        Some(first.intent_id)
    );
    assert_eq!(
        client.try_reserve_intent(&f.buyer, &offer, &ORDER, &4650),
        Err(Ok(EscrowError::BuyerAlreadyHasActiveIntent))
    );
    f.assert_conserved(&[offer]);

    let verified = client.claim_escrow(&f.submitter, &first.intent_id, &f.proof, &None);
    assert_eq!(verified.paid_fiat_cents, 4650);
    assert_eq!(f.token().balance(&f.buyer), ORDER);
    assert_eq!(f.token().balance(&f.submitter), 0);
    assert_eq!(
        client.get_intent(&first.intent_id).status,
        IntentStatus::Settled
    );
    assert_eq!(client.get_active_buyer_intent(&f.buyer), None);
    assert_eq!(f.compliance().get_remaining_24h_limit(&f.buyer), ORDER);
    let verifier = ReclaimVerifierContractClient::new(&f.env, &f.verifier);
    assert!(verifier.is_claim_used(&verified.claim_id));
    assert!(verifier.is_fiat_tx_used(&verified.rail_tx_nullifier));

    assert_eq!(
        client.try_claim_escrow(&f.submitter, &first.intent_id, &f.proof, &None),
        Err(Ok(EscrowError::IntentNotReserved))
    );
    let second = client.reserve_intent(&f.buyer, &offer, &ORDER, &4650);
    assert_eq!(second.usdc_amount, first.usdc_amount);
    assert_eq!(second.expected_fiat_cents, first.expected_fiat_cents);
    assert_eq!(second.reference, Bytes::from_slice(&f.env, b"ORD-2"));
    assert_eq!(
        client.try_claim_escrow(&f.submitter, &second.intent_id, &f.proof, &None),
        Err(Ok(EscrowError::InvalidProof))
    );
    assert_eq!(f.token().balance(&f.buyer), ORDER);
    assert_eq!(
        client.get_intent(&second.intent_id).status,
        IntentStatus::Reserved
    );
    assert_eq!(client.get_offer(&offer).locked_usdc, ORDER);
    f.assert_conserved(&[offer]);
}

#[test]
fn reflector_reciprocal_direct_and_usd_parity_round_up() {
    let f = Fixture::new();
    let client = f.client();
    let eur = f.create_offer(b"EUR", symbol_short!("EUR"), 50, 0);
    assert_eq!(
        client.quote_intent(&eur, &ORDER),
        (4653, 108_000_000_000_000)
    );
    let config = OraclePairConfig {
        oracle: f.oracle.clone(),
        asset_symbol: symbol_short!("EUR"),
        is_usd_per_unit: false,
        fixed_parity_1e14: 0,
        max_staleness_secs: 3600,
    };
    client.set_oracle_pair(&symbol_short!("EUR"), &config);
    MockOracleClient::new(&f.env, &f.oracle)
        .set_price(&92_000_000_000_000, &f.env.ledger().timestamp());
    assert_eq!(
        client.quote_intent(&eur, &ORDER),
        (4623, 92_000_000_000_000)
    );
    assert_eq!(
        client.quote_intent(&eur, &(ORDER + 1)),
        (4624, 92_000_000_000_000)
    );
    assert_eq!(
        client.try_reserve_intent(&f.buyer, &eur, &ORDER, &4622),
        Err(Ok(EscrowError::SlippageExceeded))
    );

    let usd = f.create_offer(b"USD", symbol_short!("USD"), 0, 10_000_000);
    assert_eq!(
        client.quote_intent(&usd, &(ORDER + 1)),
        (5001, 100_000_000_000_000)
    );
    f.env
        .ledger()
        .set_timestamp(f.env.ledger().timestamp() + 3601);
    assert_eq!(
        client.try_quote_intent(&eur, &ORDER),
        Err(Ok(EscrowError::StaleOraclePrice))
    );
    f.assert_conserved(&[eur, usd]);
}

#[test]
fn expiry_boundary_and_lp_liquidity_conserve_funds() {
    let f = Fixture::new();
    let client = f.client();
    let offer = f.offer();
    let intent = client.reserve_intent(&f.buyer, &offer, &ORDER, &4650);
    assert_eq!(intent.expires_at - intent.created_at, 900);
    assert_eq!(
        client.try_expire_intent(&intent.intent_id),
        Err(Ok(EscrowError::IntentNotYetExpired))
    );
    assert_eq!(
        client.try_withdraw_liquidity(&f.lp, &offer, &(INITIAL - ORDER + 1)),
        Err(Ok(EscrowError::InsufficientOfferLiquidity))
    );
    assert_eq!(
        client.try_withdraw_liquidity(&f.admin, &offer, &1),
        Err(Ok(EscrowError::Unauthorized))
    );
    client.withdraw_liquidity(&f.lp, &offer, &(INITIAL - ORDER));
    f.assert_conserved(&[offer]);

    f.env.ledger().set_timestamp(intent.expires_at);
    assert_eq!(
        client.try_expire_intent(&intent.intent_id),
        Err(Ok(EscrowError::IntentNotYetExpired))
    );
    f.env.ledger().set_timestamp(intent.expires_at + 1);
    assert_eq!(
        client.try_claim_escrow(&f.submitter, &intent.intent_id, &f.proof, &None),
        Err(Ok(EscrowError::IntentExpired))
    );
    client.expire_intent(&intent.intent_id);
    assert_eq!(
        client.get_intent(&intent.intent_id).status,
        IntentStatus::Expired
    );
    assert_eq!(client.get_active_buyer_intent(&f.buyer), None);
    assert_eq!(client.get_offer(&offer).available_usdc, ORDER);
    assert_eq!(client.get_offer(&offer).locked_usdc, 0);
    assert_eq!(
        client.try_expire_intent(&intent.intent_id),
        Err(Ok(EscrowError::IntentNotReserved))
    );
    f.assert_conserved(&[offer]);

    client.set_offer_active(&f.lp, &offer, &false);
    assert_eq!(
        client.try_reserve_intent(&f.buyer, &offer, &ORDER, &4650),
        Err(Ok(EscrowError::OfferInactive))
    );
    client.deposit_liquidity(&f.lp, &offer, &ORDER);
    client.withdraw_liquidity(&f.lp, &offer, &(2 * ORDER));
    f.assert_conserved(&[offer]);
}

#[test]
fn compliance_recheck_rolls_back_nullifiers_and_escrow_updates() {
    let f = Fixture::new();
    let client = f.client();
    let offer = f.offer();
    f.compliance().set_denylisted(&f.buyer, &true);
    assert_eq!(
        client.try_reserve_intent(&f.buyer, &offer, &ORDER, &4650),
        Err(Ok(EscrowError::ComplianceRejected))
    );
    f.compliance().set_denylisted(&f.buyer, &false);
    let intent = client.reserve_intent(&f.buyer, &offer, &ORDER, &4650);
    f.compliance().set_denylisted(&f.buyer, &true);
    assert_eq!(
        client.try_claim_escrow(&f.submitter, &intent.intent_id, &f.proof, &None),
        Err(Ok(EscrowError::ComplianceRejected))
    );
    let verifier = ReclaimVerifierContractClient::new(&f.env, &f.verifier);
    assert!(!verifier.is_claim_used(&f.proof.signed_claim.claim.identifier));
    assert_eq!(
        client.get_intent(&intent.intent_id).status,
        IntentStatus::Reserved
    );
    assert_eq!(client.get_offer(&offer).locked_usdc, ORDER);
    assert_eq!(f.token().balance(&f.buyer), 0);
    f.assert_conserved(&[offer]);

    f.compliance().set_denylisted(&f.buyer, &false);
    client.claim_escrow(&f.submitter, &intent.intent_id, &f.proof, &None);
    assert_eq!(f.token().balance(&f.buyer), ORDER);
    f.assert_conserved(&[offer]);
}

#[test]
fn buyer_can_cancel_and_lp_floor_is_enforced() {
    let f = Fixture::new();
    let client = f.client();
    let guarded = f.create_offer(b"EUR", symbol_short!("EUR"), 0, 10_000_000);
    assert_eq!(
        client.try_quote_intent(&guarded, &ORDER),
        Err(Ok(EscrowError::LpFloorBreached))
    );
    let offer = f.offer();
    let intent = client.reserve_intent(&f.buyer, &offer, &ORDER, &4650);
    assert_eq!(
        client.try_cancel_intent(&f.lp, &intent.intent_id),
        Err(Ok(EscrowError::Unauthorized))
    );
    client.cancel_intent(&f.buyer, &intent.intent_id);
    assert_eq!(
        client.get_intent(&intent.intent_id).status,
        IntentStatus::Cancelled
    );
    assert_eq!(client.get_active_buyer_intent(&f.buyer), None);
    assert_eq!(client.get_offer(&offer).available_usdc, INITIAL);
    f.assert_conserved(&[guarded, offer]);
}
