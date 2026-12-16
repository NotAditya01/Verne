#![no_std]

use soroban_reclaim_core::{
    verify_transfer, ExpectedTransferClaim, ReclaimProof, VerifiedTransfer, VerifierError,
};
use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, Address, BytesN, Env, Symbol, Vec,
};

const INSTANCE_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL: u32 = 518_400;
const NULLIFIER_THRESHOLD: u32 = 518_400;
const NULLIFIER_TTL: u32 = 3_110_400;

#[contracttype]
enum DataKey {
    Admin,
    AuthorizedEscrow,
    Witnesses,
    MaxClaimAgeSecs,
    ClaimNullifier(BytesN<32>),
    RailTxNullifier(BytesN<32>),
}

#[contractevent(topics = ["ver_ok"], data_format = "vec")]
struct VerificationEvent {
    #[topic]
    claim_id: BytesN<32>,
    #[topic]
    rail: Symbol,
    rail_tx_nullifier: BytesN<32>,
    paid_fiat_cents: i128,
    witness: BytesN<20>,
}

#[contractevent(topics = ["wit_add"], data_format = "single-value")]
struct WitnessAdded {
    #[topic]
    admin: Address,
    witness: BytesN<20>,
}

#[contract]
pub struct ReclaimVerifierContract;

#[contractimpl]
impl ReclaimVerifierContract {
    pub fn __constructor(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        extend_instance(&env);
    }

    pub fn initialize(
        env: Env,
        admin: Address,
        initial_witnesses: Vec<BytesN<20>>,
        max_claim_age_secs: u64,
    ) -> Result<(), VerifierError> {
        if admin != require_admin(&env)? {
            return Err(VerifierError::Unauthorized);
        }
        let storage = env.storage().instance();
        if storage.has(&DataKey::Witnesses) {
            return Err(VerifierError::AlreadyInitialized);
        }
        if initial_witnesses.is_empty() || max_claim_age_secs == 0 {
            return Err(VerifierError::InvalidConfiguration);
        }
        let mut witnesses = Vec::new(&env);
        for witness in initial_witnesses {
            if !witnesses.contains(&witness) {
                witnesses.push_back(witness);
            }
        }
        storage.set(&DataKey::Witnesses, &witnesses);
        storage.set(&DataKey::MaxClaimAgeSecs, &max_claim_age_secs);
        extend_instance(&env);
        Ok(())
    }

    pub fn set_authorized_escrow(env: Env, escrow: Address) -> Result<(), VerifierError> {
        require_admin(&env)?;
        env.storage()
            .instance()
            .set(&DataKey::AuthorizedEscrow, &escrow);
        extend_instance(&env);
        Ok(())
    }

    pub fn verify_proof_view(
        env: Env,
        proof: ReclaimProof,
        expected: ExpectedTransferClaim,
    ) -> Result<VerifiedTransfer, VerifierError> {
        let instance = env.storage().instance();
        let witnesses = instance
            .get(&DataKey::Witnesses)
            .ok_or(VerifierError::InvalidConfiguration)?;
        let max_age = instance
            .get(&DataKey::MaxClaimAgeSecs)
            .ok_or(VerifierError::InvalidConfiguration)?;
        verify_transfer(&env, &proof, &expected, &witnesses, max_age)
    }

    pub fn verify_and_consume(
        env: Env,
        caller: Address,
        proof: ReclaimProof,
        expected: ExpectedTransferClaim,
    ) -> Result<VerifiedTransfer, VerifierError> {
        let escrow: Option<Address> = env.storage().instance().get(&DataKey::AuthorizedEscrow);
        if escrow.as_ref() != Some(&caller) {
            return Err(VerifierError::Unauthorized);
        }
        caller.require_auth();
        let rail = expected.rail.clone();
        let transfer = Self::verify_proof_view(env.clone(), proof, expected)?;
        let claim_key = DataKey::ClaimNullifier(transfer.claim_id.clone());
        let rail_key = DataKey::RailTxNullifier(transfer.rail_tx_nullifier.clone());
        let storage = env.storage().persistent();
        if storage.has(&claim_key) {
            return Err(VerifierError::ClaimAlreadyUsed);
        }
        if storage.has(&rail_key) {
            return Err(VerifierError::FiatTransferAlreadyUsed);
        }
        let ttl = NULLIFIER_TTL.min(env.storage().max_ttl());
        for key in [claim_key, rail_key] {
            storage.set(&key, &true);
            storage.extend_ttl(&key, NULLIFIER_THRESHOLD.min(ttl), ttl);
        }
        extend_instance(&env);
        VerificationEvent {
            claim_id: transfer.claim_id.clone(),
            rail,
            rail_tx_nullifier: transfer.rail_tx_nullifier.clone(),
            paid_fiat_cents: transfer.paid_fiat_cents,
            witness: transfer.witness.clone(),
        }
        .publish(&env);
        Ok(transfer)
    }

    pub fn is_claim_used(env: Env, claim_id: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::ClaimNullifier(claim_id))
    }

    pub fn is_fiat_tx_used(env: Env, rail_tx_nullifier: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::RailTxNullifier(rail_tx_nullifier))
    }

    pub fn add_witness(env: Env, witness: BytesN<20>) -> Result<(), VerifierError> {
        let admin = require_admin(&env)?;
        let storage = env.storage().instance();
        let mut witnesses: Vec<BytesN<20>> = storage
            .get(&DataKey::Witnesses)
            .ok_or(VerifierError::InvalidConfiguration)?;
        if !witnesses.contains(&witness) {
            witnesses.push_back(witness.clone());
            storage.set(&DataKey::Witnesses, &witnesses);
            WitnessAdded { admin, witness }.publish(&env);
        }
        extend_instance(&env);
        Ok(())
    }

    pub fn remove_witness(env: Env, witness: BytesN<20>) -> Result<(), VerifierError> {
        require_admin(&env)?;
        let storage = env.storage().instance();
        let mut witnesses: Vec<BytesN<20>> = storage
            .get(&DataKey::Witnesses)
            .ok_or(VerifierError::InvalidConfiguration)?;
        if let Some(index) = witnesses.first_index_of(&witness) {
            witnesses.remove(index);
            storage.set(&DataKey::Witnesses, &witnesses);
        }
        extend_instance(&env);
        Ok(())
    }
}

fn require_admin(env: &Env) -> Result<Address, VerifierError> {
    let admin: Address = env
        .storage()
        .instance()
        .get(&DataKey::Admin)
        .ok_or(VerifierError::Unauthorized)?;
    admin.require_auth();
    Ok(admin)
}

fn extend_instance(env: &Env) {
    let ttl = INSTANCE_TTL.min(env.storage().max_ttl());
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_THRESHOLD.min(ttl), ttl);
}

#[cfg(test)]
mod tests;
