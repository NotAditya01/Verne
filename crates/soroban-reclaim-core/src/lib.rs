#![no_std]

use soroban_sdk::{contracterror, contracttype, symbol_short, Bytes, BytesN, Env, Symbol, Vec};

pub mod eip191;
pub mod parser;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimInfo {
    pub provider: Bytes,
    pub parameters: Bytes,
    pub context: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompleteClaimData {
    pub identifier: BytesN<32>,
    pub owner: Bytes,
    pub timestamp_s: u64,
    pub epoch: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedClaim {
    pub claim: CompleteClaimData,
    pub signature: BytesN<65>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReclaimProof {
    pub claim_info: ClaimInfo,
    pub signed_claim: SignedClaim,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedTransferClaim {
    pub rail: Symbol,
    pub expected_recipient: Bytes,
    pub min_fiat_cents: i128,
    pub expected_currency: Bytes,
    pub expected_reference: Bytes,
    pub min_timestamp_s: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTransfer {
    pub claim_id: BytesN<32>,
    pub rail_tx_nullifier: BytesN<32>,
    pub fiat_tx_id: Bytes,
    pub paid_fiat_cents: i128,
    pub witness: BytesN<20>,
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VerifierError {
    AlreadyInitialized = 1,
    Unauthorized = 2,
    InvalidProvider = 3,
    IdentifierMismatch = 4,
    InvalidRecoveryId = 5,
    HighSSignature = 6,
    InvalidPublicKeyPrefix = 7,
    WitnessNotAuthorized = 8,
    ClaimTimestampTooOld = 9,
    ClaimBeforeIntentCreation = 10,
    InvalidProviderUrl = 11,
    MalformedClaimPayload = 12,
    TransferIdUrlMismatch = 13,
    TransferNotSent = 14,
    RecipientMismatch = 15,
    CurrencyMismatch = 16,
    InsufficientFiatAmount = 17,
    ReferenceMismatch = 18,
    ClaimAlreadyUsed = 19,
    FiatTransferAlreadyUsed = 20,
    InvalidConfiguration = 21,
    FutureClaimTimestamp = 22,
}

pub const WISE_URL: &[u8] = b"https://api.wise-sandbox.com/v1/transfers/";

pub fn verify_transfer(
    env: &Env,
    proof: &ReclaimProof,
    expected: &ExpectedTransferClaim,
    witnesses: &Vec<BytesN<20>>,
    max_claim_age_secs: u64,
) -> Result<VerifiedTransfer, VerifierError> {
    use VerifierError::*;
    let info = &proof.claim_info;
    if expected.rail != symbol_short!("WISE") || expected.min_fiat_cents <= 0 {
        return Err(InvalidConfiguration);
    }
    if info.provider != Bytes::from_slice(env, b"http") {
        return Err(InvalidProvider);
    }
    if info.parameters.len() > 8192 || info.context.len() > 8192 {
        return Err(MalformedClaimPayload);
    }
    let claim = &proof.signed_claim.claim;
    let claim_id = eip191::identifier(env, info);
    if claim_id != claim.identifier {
        return Err(IdentifierMismatch);
    }
    let witness = eip191::recover_witness(env, &proof.signed_claim)?;
    if !witnesses.contains(&witness) {
        return Err(WitnessNotAuthorized);
    }

    let now = env.ledger().timestamp();
    if claim.timestamp_s > now.saturating_add(60) {
        return Err(FutureClaimTimestamp);
    }
    if now.saturating_sub(claim.timestamp_s) > max_claim_age_secs {
        return Err(ClaimTimestampTooOld);
    }
    if claim.timestamp_s < expected.min_timestamp_s.saturating_sub(60) {
        return Err(ClaimBeforeIntentCreation);
    }

    let url_id = parser::wise_url_id(&info.parameters)?;
    let transfer = parser::parse_claim_context(&info.context)?;
    if transfer.id != url_id {
        return Err(TransferIdUrlMismatch);
    }
    if transfer.status != Bytes::from_slice(env, b"outgoing_payment_sent") {
        return Err(TransferNotSent);
    }
    if transfer.recipient != expected.expected_recipient {
        return Err(RecipientMismatch);
    }
    if transfer.currency != expected.expected_currency {
        return Err(CurrencyMismatch);
    }
    if transfer.reference != expected.expected_reference {
        return Err(ReferenceMismatch);
    }
    if transfer.paid_fiat_cents < expected.min_fiat_cents {
        return Err(InsufficientFiatAmount);
    }
    let mut rail_key = Bytes::from_slice(env, b"WISE:");
    rail_key.append(&url_id);
    Ok(VerifiedTransfer {
        claim_id,
        rail_tx_nullifier: env.crypto().keccak256(&rail_key).to_bytes(),
        fiat_tx_id: url_id,
        paid_fiat_cents: transfer.paid_fiat_cents,
        witness,
    })
}

#[cfg(test)]
mod tests;
