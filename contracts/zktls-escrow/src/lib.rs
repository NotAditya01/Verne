#![no_std]

use soroban_reclaim_core::{ExpectedTransferClaim, ReclaimProof, VerifiedTransfer};
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    symbol_short, token, Address, Bytes, BytesN, Env, IntoVal, Symbol, Val,
};

mod fx;
pub use fx::{OraclePairConfig, Sep40, Sep40Asset, Sep40PriceData};

const INTENT_TTL_SECS: u64 = 900;
const TTL_THRESHOLD: u32 = 17_280;
const STORAGE_TTL: u32 = 518_400;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LpOffer {
    pub offer_id: u64,
    pub lp: Address,
    pub rail: Symbol,
    pub fiat_currency: Bytes,
    pub currency_symbol: Symbol,
    pub wise_recipient_id: Bytes,
    pub available_usdc: i128,
    pub locked_usdc: i128,
    pub spread_bps: u32,
    pub min_fiat_rate_1e7: i128,
    pub min_order_usdc: i128,
    pub max_order_usdc: i128,
    pub is_active: bool,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentStatus {
    Reserved = 0,
    Settled = 1,
    Expired = 2,
    Cancelled = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderIntent {
    pub intent_id: u64,
    pub offer_id: u64,
    pub buyer: Address,
    pub usdc_amount: i128,
    pub expected_fiat_cents: i128,
    pub fiat_currency: Bytes,
    pub rail: Symbol,
    pub wise_recipient_id: Bytes,
    pub reference: Bytes,
    pub quoted_oracle_price: i128,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: IntentStatus,
}

#[contracttype]
#[derive(Clone)]
struct Contracts {
    usdc: Address,
    verifier: Address,
    compliance: Address,
}

#[contracttype]
enum Key {
    Admin,
    Contracts,
    ReservationsPaused,
    NextOfferId,
    NextIntentId,
    OraclePair(Symbol),
    Offer(u64),
    // Persistent entries can be restored after archival.
    Intent(u64),
    ActiveBuyerIntent(Address),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowError {
    AlreadyInitialized = 1,
    Unauthorized = 2,
    ReservationsPaused = 3,
    InvalidAmount = 4,
    InvalidSpreadBps = 5,
    InvalidOrderBounds = 6,
    OraclePairNotConfigured = 7,
    OraclePriceMissing = 8,
    StaleOraclePrice = 9,
    LpFloorBreached = 10,
    SlippageExceeded = 11,
    OfferNotFound = 12,
    OfferInactive = 13,
    InsufficientOfferLiquidity = 14,
    BuyerAlreadyHasActiveIntent = 15,
    IntentNotFound = 16,
    IntentNotReserved = 17,
    IntentExpired = 18,
    IntentNotYetExpired = 19,
    MathOverflow = 20,
    InvalidWiseOffer = 21,
    InvalidBuyer = 22,
    ComplianceRejected = 23,
    InvalidProof = 24,
    InvalidConfiguration = 25,
}

#[contractclient(name = "VerifierClient")]
pub trait Verifier {
    fn verify_and_consume(
        env: Env,
        caller: Address,
        proof: ReclaimProof,
        expected: ExpectedTransferClaim,
    ) -> VerifiedTransfer;
}

#[contractclient(name = "PolicyClient")]
pub trait Policy {
    fn pre_check_intent(env: Env, escrow_caller: Address, user: Address, usdc_amount: i128);
    fn record_settlement(
        env: Env,
        escrow_caller: Address,
        user: Address,
        usdc_amount: i128,
        claim_id: BytesN<32>,
        viewing_key_commitment: Option<BytesN<32>>,
    );
}

#[contractevent(topics = ["ofr_new"], data_format = "vec")]
struct OfferCreated {
    #[topic]
    offer_id: u64,
    #[topic]
    lp: Address,
    rail: Symbol,
    currency: Symbol,
    initial_usdc: i128,
    spread_bps: u32,
}

#[contractevent(topics = ["ofr_liq"], data_format = "vec")]
struct OfferLiquidity {
    #[topic]
    offer_id: u64,
    #[topic]
    lp: Address,
    delta_usdc: i128,
    available_usdc: i128,
}

#[contractevent(topics = ["int_res"], data_format = "vec")]
struct IntentReserved {
    #[topic]
    intent_id: u64,
    #[topic]
    buyer: Address,
    offer_id: u64,
    usdc_amount: i128,
    expected_fiat_cents: i128,
    expires_at: u64,
}

#[contractevent(topics = ["int_set"], data_format = "vec")]
struct IntentSettled {
    #[topic]
    intent_id: u64,
    #[topic]
    buyer: Address,
    offer_id: u64,
    usdc_amount: i128,
    claim_id: BytesN<32>,
}

#[contractevent(topics = ["int_rel"], data_format = "vec")]
struct IntentReleased {
    #[topic]
    intent_id: u64,
    #[topic]
    status: u32,
    offer_id: u64,
    unlocked_usdc: i128,
}

#[contract]
pub struct ZkTlsEscrowContract;

#[contractimpl]
impl ZkTlsEscrowContract {
    pub fn __constructor(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&Key::Admin, &admin);
        extend_instance(&env);
    }

    pub fn init(
        env: Env,
        admin: Address,
        usdc_token: Address,
        verifier: Address,
        compliance: Address,
        reflector_oracle: Address,
    ) -> Result<(), EscrowError> {
        if require_admin(&env)? != admin {
            return Err(EscrowError::Unauthorized);
        }
        let instance = env.storage().instance();
        if instance.has(&Key::Contracts) {
            return Err(EscrowError::AlreadyInitialized);
        }
        if token::TokenClient::new(&env, &usdc_token).decimals() != 7 {
            return Err(EscrowError::InvalidConfiguration);
        }
        instance.set(
            &Key::Contracts,
            &Contracts {
                usdc: usdc_token,
                verifier,
                compliance,
            },
        );
        for currency in [symbol_short!("EUR"), symbol_short!("USD")] {
            let config = OraclePairConfig {
                oracle: reflector_oracle.clone(),
                asset_symbol: currency.clone(),
                is_usd_per_unit: true,
                fixed_parity_1e14: if currency == symbol_short!("USD") {
                    100_000_000_000_000
                } else {
                    0
                },
                max_staleness_secs: 3600,
            };
            instance.set(&Key::OraclePair(currency), &config);
        }
        extend_instance(&env);
        Ok(())
    }

    pub fn set_oracle_pair(
        env: Env,
        currency_symbol: Symbol,
        config: OraclePairConfig,
    ) -> Result<(), EscrowError> {
        require_admin(&env)?;
        contracts(&env)?;
        if !matches_currency(&currency_symbol)
            || config.asset_symbol != currency_symbol
            || config.fixed_parity_1e14 < 0
            || config.max_staleness_secs == 0
            || (currency_symbol != symbol_short!("USD") && config.fixed_parity_1e14 != 0)
        {
            return Err(EscrowError::InvalidConfiguration);
        }
        env.storage()
            .instance()
            .set(&Key::OraclePair(currency_symbol), &config);
        extend_instance(&env);
        Ok(())
    }

    pub fn set_reservations_paused(env: Env, paused: bool) -> Result<(), EscrowError> {
        require_admin(&env)?;
        env.storage()
            .instance()
            .set(&Key::ReservationsPaused, &paused);
        extend_instance(&env);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_offer(
        env: Env,
        lp: Address,
        rail: Symbol,
        fiat_currency: Bytes,
        currency_symbol: Symbol,
        wise_recipient_id: Bytes,
        initial_usdc: i128,
        spread_bps: u32,
        min_fiat_rate_1e7: i128,
        min_order_usdc: i128,
        max_order_usdc: i128,
    ) -> Result<u64, EscrowError> {
        use EscrowError::*;
        lp.require_auth();
        let config = contracts(&env)?;
        positive(initial_usdc)?;
        if spread_bps > 500 {
            return Err(InvalidSpreadBps);
        }
        if min_fiat_rate_1e7 < 0 || min_order_usdc <= 0 || max_order_usdc < min_order_usdc {
            return Err(InvalidOrderBounds);
        }
        let code: &[u8] = if currency_symbol == symbol_short!("EUR") {
            b"EUR"
        } else {
            b"USD"
        };
        if rail != symbol_short!("WISE")
            || !matches_currency(&currency_symbol)
            || fiat_currency != Bytes::from_slice(&env, code)
            || wise_recipient_id.is_empty()
            || wise_recipient_id.len() > 20
            || wise_recipient_id.first() == Some(b'0')
            || !wise_recipient_id.iter().all(|byte| byte.is_ascii_digit())
        {
            return Err(InvalidWiseOffer);
        }
        let offer_id = next_id(&env, &Key::NextOfferId)?;
        let offer = LpOffer {
            offer_id,
            lp: lp.clone(),
            rail: rail.clone(),
            fiat_currency,
            currency_symbol: currency_symbol.clone(),
            wise_recipient_id,
            available_usdc: initial_usdc,
            locked_usdc: 0,
            spread_bps,
            min_fiat_rate_1e7,
            min_order_usdc,
            max_order_usdc,
            is_active: true,
        };
        save(&env, &Key::Offer(offer_id), &offer);
        token::TokenClient::new(&env, &config.usdc).transfer(
            &lp,
            &env.current_contract_address(),
            &initial_usdc,
        );
        OfferCreated {
            offer_id,
            lp,
            rail,
            currency: currency_symbol,
            initial_usdc,
            spread_bps,
        }
        .publish(&env);
        Ok(offer_id)
    }

    pub fn deposit_liquidity(
        env: Env,
        lp: Address,
        offer_id: u64,
        usdc_amount: i128,
    ) -> Result<(), EscrowError> {
        move_liquidity(&env, &lp, offer_id, usdc_amount, true)
    }

    pub fn withdraw_liquidity(
        env: Env,
        lp: Address,
        offer_id: u64,
        usdc_amount: i128,
    ) -> Result<(), EscrowError> {
        move_liquidity(&env, &lp, offer_id, usdc_amount, false)
    }

    pub fn set_offer_active(
        env: Env,
        lp: Address,
        offer_id: u64,
        is_active: bool,
    ) -> Result<(), EscrowError> {
        let mut offer = owned_offer(&env, &lp, offer_id)?;
        offer.is_active = is_active;
        save(&env, &Key::Offer(offer_id), &offer);
        Ok(())
    }

    pub fn reserve_intent(
        env: Env,
        buyer: Address,
        offer_id: u64,
        usdc_amount: i128,
        max_fiat_cents: i128,
    ) -> Result<OrderIntent, EscrowError> {
        use EscrowError::*;
        require_contract_buyer(&buyer)?;
        buyer.require_auth();
        let config = contracts(&env)?;
        if env
            .storage()
            .instance()
            .get(&Key::ReservationsPaused)
            .unwrap_or(false)
        {
            return Err(ReservationsPaused);
        }
        let active = Key::ActiveBuyerIntent(buyer.clone());
        if env.storage().persistent().has(&active) {
            return Err(BuyerAlreadyHasActiveIntent);
        }
        positive(max_fiat_cents)?;
        let mut offer = load_offer(&env, offer_id)?;
        let (expected_fiat_cents, quoted_oracle_price) = quote_offer(&env, &offer, usdc_amount)?;
        if expected_fiat_cents > max_fiat_cents {
            return Err(SlippageExceeded);
        }
        if !matches!(
            PolicyClient::new(&env, &config.compliance).try_pre_check_intent(
                &env.current_contract_address(),
                &buyer,
                &usdc_amount
            ),
            Ok(Ok(()))
        ) {
            return Err(ComplianceRejected);
        }

        let intent_id = next_id(&env, &Key::NextIntentId)?;
        let created_at = env.ledger().timestamp();
        let expires_at = created_at
            .checked_add(INTENT_TTL_SECS)
            .ok_or(MathOverflow)?;
        let intent = OrderIntent {
            intent_id,
            offer_id,
            buyer: buyer.clone(),
            usdc_amount,
            expected_fiat_cents,
            fiat_currency: offer.fiat_currency.clone(),
            rail: offer.rail.clone(),
            wise_recipient_id: offer.wise_recipient_id.clone(),
            reference: order_reference(&env, intent_id),
            quoted_oracle_price,
            created_at,
            expires_at,
            status: IntentStatus::Reserved,
        };
        offer.available_usdc -= usdc_amount;
        offer.locked_usdc = offer
            .locked_usdc
            .checked_add(usdc_amount)
            .ok_or(MathOverflow)?;
        save(&env, &Key::Offer(offer_id), &offer);
        save(&env, &Key::Intent(intent_id), &intent);
        save(&env, &active, &intent_id);
        IntentReserved {
            intent_id,
            buyer,
            offer_id,
            usdc_amount,
            expected_fiat_cents,
            expires_at,
        }
        .publish(&env);
        Ok(intent)
    }

    pub fn claim_escrow(
        env: Env,
        submitter: Address,
        intent_id: u64,
        proof: ReclaimProof,
        viewing_key_commitment: Option<BytesN<32>>,
    ) -> Result<VerifiedTransfer, EscrowError> {
        use EscrowError::*;
        submitter.require_auth();
        let mut intent = reserved_intent(&env, intent_id)?;
        if env.ledger().timestamp() > intent.expires_at {
            return Err(IntentExpired);
        }
        let config = contracts(&env)?;
        let expected = ExpectedTransferClaim {
            rail: intent.rail.clone(),
            expected_recipient: intent.wise_recipient_id.clone(),
            min_fiat_cents: intent.expected_fiat_cents,
            expected_currency: intent.fiat_currency.clone(),
            expected_reference: intent.reference.clone(),
            min_timestamp_s: intent.created_at,
        };
        let escrow = env.current_contract_address();
        finish_intent(&env, &mut intent, IntentStatus::Settled)?;
        let verified = match VerifierClient::new(&env, &config.verifier)
            .try_verify_and_consume(&escrow, &proof, &expected)
        {
            Ok(Ok(verified)) => verified,
            _ => return Err(InvalidProof),
        };
        if !matches!(
            PolicyClient::new(&env, &config.compliance).try_record_settlement(
                &escrow,
                &intent.buyer,
                &intent.usdc_amount,
                &verified.claim_id,
                &viewing_key_commitment,
            ),
            Ok(Ok(()))
        ) {
            return Err(ComplianceRejected);
        }
        token::TokenClient::new(&env, &config.usdc).transfer(
            &escrow,
            &intent.buyer,
            &intent.usdc_amount,
        );
        IntentSettled {
            intent_id,
            buyer: intent.buyer,
            offer_id: intent.offer_id,
            usdc_amount: intent.usdc_amount,
            claim_id: verified.claim_id.clone(),
        }
        .publish(&env);
        Ok(verified)
    }

    pub fn cancel_intent(env: Env, buyer: Address, intent_id: u64) -> Result<(), EscrowError> {
        let mut intent = reserved_intent(&env, intent_id)?;
        if buyer != intent.buyer {
            return Err(EscrowError::Unauthorized);
        }
        buyer.require_auth();
        if env.ledger().timestamp() > intent.expires_at {
            return Err(EscrowError::IntentExpired);
        }
        finish_intent(&env, &mut intent, IntentStatus::Cancelled)
    }

    pub fn expire_intent(env: Env, intent_id: u64) -> Result<(), EscrowError> {
        let mut intent = reserved_intent(&env, intent_id)?;
        if env.ledger().timestamp() <= intent.expires_at {
            return Err(EscrowError::IntentNotYetExpired);
        }
        finish_intent(&env, &mut intent, IntentStatus::Expired)
    }

    pub fn quote_intent(
        env: Env,
        offer_id: u64,
        usdc_amount: i128,
    ) -> Result<(i128, i128), EscrowError> {
        quote_offer(&env, &load_offer(&env, offer_id)?, usdc_amount)
    }

    pub fn get_offer(env: Env, offer_id: u64) -> Result<LpOffer, EscrowError> {
        load_offer(&env, offer_id)
    }

    pub fn get_intent(env: Env, intent_id: u64) -> Result<OrderIntent, EscrowError> {
        env.storage()
            .persistent()
            .get(&Key::Intent(intent_id))
            .ok_or(EscrowError::IntentNotFound)
    }

    pub fn get_active_buyer_intent(env: Env, buyer: Address) -> Option<u64> {
        env.storage()
            .persistent()
            .get(&Key::ActiveBuyerIntent(buyer))
    }
}

fn require_contract_buyer(buyer: &Address) -> Result<(), EscrowError> {
    let address = buyer.to_string();
    let mut encoded = [0; 56];
    if address.len() != encoded.len() as u32 {
        return Err(EscrowError::InvalidBuyer);
    }
    address.copy_into_slice(&mut encoded);
    if encoded[0] != b'C' {
        return Err(EscrowError::InvalidBuyer);
    }
    Ok(())
}

fn matches_currency(currency: &Symbol) -> bool {
    *currency == symbol_short!("EUR") || *currency == symbol_short!("USD")
}

fn require_admin(env: &Env) -> Result<Address, EscrowError> {
    let admin: Address = env
        .storage()
        .instance()
        .get(&Key::Admin)
        .ok_or(EscrowError::Unauthorized)?;
    admin.require_auth();
    Ok(admin)
}

fn contracts(env: &Env) -> Result<Contracts, EscrowError> {
    env.storage()
        .instance()
        .get(&Key::Contracts)
        .ok_or(EscrowError::InvalidConfiguration)
}

fn positive(amount: i128) -> Result<(), EscrowError> {
    if amount <= 0 {
        Err(EscrowError::InvalidAmount)
    } else {
        Ok(())
    }
}

fn load_offer(env: &Env, id: u64) -> Result<LpOffer, EscrowError> {
    env.storage()
        .persistent()
        .get(&Key::Offer(id))
        .ok_or(EscrowError::OfferNotFound)
}

fn owned_offer(env: &Env, lp: &Address, id: u64) -> Result<LpOffer, EscrowError> {
    let offer = load_offer(env, id)?;
    if &offer.lp != lp {
        return Err(EscrowError::Unauthorized);
    }
    lp.require_auth();
    Ok(offer)
}

fn move_liquidity(
    env: &Env,
    lp: &Address,
    offer_id: u64,
    amount: i128,
    deposit: bool,
) -> Result<(), EscrowError> {
    positive(amount)?;
    let mut offer = owned_offer(env, lp, offer_id)?;
    let config = contracts(env)?;
    let escrow = env.current_contract_address();
    let (from, to, delta) = if deposit {
        (lp, &escrow, amount)
    } else {
        if amount > offer.available_usdc {
            return Err(EscrowError::InsufficientOfferLiquidity);
        }
        (&escrow, lp, -amount)
    };
    offer.available_usdc = offer
        .available_usdc
        .checked_add(delta)
        .ok_or(EscrowError::MathOverflow)?;
    save(env, &Key::Offer(offer_id), &offer);
    token::TokenClient::new(env, &config.usdc).transfer(from, to, &amount);
    OfferLiquidity {
        offer_id,
        lp: lp.clone(),
        delta_usdc: delta,
        available_usdc: offer.available_usdc,
    }
    .publish(env);
    Ok(())
}

fn quote_offer(env: &Env, offer: &LpOffer, amount: i128) -> Result<(i128, i128), EscrowError> {
    use EscrowError::*;
    positive(amount)?;
    if !offer.is_active {
        return Err(OfferInactive);
    }
    if amount < offer.min_order_usdc || amount > offer.max_order_usdc {
        return Err(InvalidOrderBounds);
    }
    if amount > offer.available_usdc {
        return Err(InsufficientOfferLiquidity);
    }
    let config = env
        .storage()
        .instance()
        .get(&Key::OraclePair(offer.currency_symbol.clone()))
        .ok_or(OraclePairNotConfigured)?;
    fx::quote(env, offer, amount, &config)
}

fn reserved_intent(env: &Env, id: u64) -> Result<OrderIntent, EscrowError> {
    let intent = ZkTlsEscrowContract::get_intent(env.clone(), id)?;
    if intent.status != IntentStatus::Reserved {
        return Err(EscrowError::IntentNotReserved);
    }
    Ok(intent)
}

fn finish_intent(
    env: &Env,
    intent: &mut OrderIntent,
    status: IntentStatus,
) -> Result<(), EscrowError> {
    let mut offer = load_offer(env, intent.offer_id)?;
    if offer.locked_usdc < intent.usdc_amount {
        return Err(EscrowError::InsufficientOfferLiquidity);
    }
    offer.locked_usdc -= intent.usdc_amount;
    if status != IntentStatus::Settled {
        offer.available_usdc = offer
            .available_usdc
            .checked_add(intent.usdc_amount)
            .ok_or(EscrowError::MathOverflow)?;
        IntentReleased {
            intent_id: intent.intent_id,
            status: status as u32,
            offer_id: intent.offer_id,
            unlocked_usdc: intent.usdc_amount,
        }
        .publish(env);
    }
    intent.status = status;
    save(env, &Key::Offer(intent.offer_id), &offer);
    save(env, &Key::Intent(intent.intent_id), intent);
    env.storage()
        .persistent()
        .remove(&Key::ActiveBuyerIntent(intent.buyer.clone()));
    Ok(())
}

fn next_id(env: &Env, key: &Key) -> Result<u64, EscrowError> {
    let storage = env.storage().instance();
    let current = storage.get::<_, u64>(key).unwrap_or(0);
    let next = current.checked_add(1).ok_or(EscrowError::MathOverflow)?;
    storage.set(key, &next);
    Ok(next)
}

fn order_reference(env: &Env, mut id: u64) -> Bytes {
    let mut digits = [0; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (id % 10) as u8;
        id /= 10;
        if id == 0 {
            break;
        }
    }
    let mut reference = Bytes::from_slice(env, b"ORD-");
    reference.extend_from_slice(&digits[start..]);
    reference
}

fn save<V: IntoVal<Env, Val>>(env: &Env, key: &Key, value: &V) {
    let storage = env.storage().persistent();
    storage.set(key, value);
    let ttl = STORAGE_TTL.min(env.storage().max_ttl());
    storage.extend_ttl(key, TTL_THRESHOLD.min(ttl), ttl);
    extend_instance(env);
}

fn extend_instance(env: &Env) {
    let ttl = STORAGE_TTL.min(env.storage().max_ttl());
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD.min(ttl), ttl);
}

#[cfg(test)]
mod tests;
