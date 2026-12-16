#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, BytesN, Env,
};

const WINDOW: u64 = 86_400;
const THRESHOLD: u32 = 17_280;
const TTL: u32 = 518_400;

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KycTier {
    Tier0 = 0,
    Tier1 = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollingVolumeState {
    pub bucket_id: u64,
    pub prev_bucket_vol: i128,
    pub curr_bucket_vol: i128,
}

#[contracttype]
enum Key {
    Admin,
    AuthorizedEscrow,
    Caps,
    Paused,
    Denylist(Address),
    UserTier(Address),
    RollingVolume(Address),
    AuditCommitment(BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ComplianceError {
    AlreadyInitialized = 1,
    Unauthorized = 2,
    PolicyPaused = 3,
    DenylistedAddress = 4,
    InvalidAmount = 5,
    VolumeCapExceeded = 6,
    MathOverflow = 7,
}

#[contractevent(topics = ["cmp_ok"], data_format = "vec")]
struct SettlementRecorded {
    #[topic]
    user: Address,
    usdc_amount: i128,
    tier: u32,
    remaining_cap: i128,
    claim_id: BytesN<32>,
}

#[contract]
pub struct CompliancePolicyContract;

#[contractimpl]
impl CompliancePolicyContract {
    pub fn __constructor(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&Key::Admin, &admin);
        extend_instance(&env);
    }

    pub fn initialize(env: Env, admin: Address, escrow: Address) -> Result<(), ComplianceError> {
        if require_admin(&env)? != admin {
            return Err(ComplianceError::Unauthorized);
        }
        let instance = env.storage().instance();
        if instance.has(&Key::AuthorizedEscrow) {
            return Err(ComplianceError::AlreadyInitialized);
        }
        instance.set(&Key::AuthorizedEscrow, &escrow);
        instance.set(&Key::Caps, &(1_000_000_000_i128, 5_000_000_000_i128));
        extend_instance(&env);
        Ok(())
    }

    pub fn set_denylisted(env: Env, user: Address, blocked: bool) -> Result<(), ComplianceError> {
        require_admin(&env)?;
        let key = Key::Denylist(user);
        if blocked {
            set_persistent(&env, &key, &true);
        } else {
            env.storage().persistent().remove(&key);
        }
        extend_instance(&env);
        Ok(())
    }

    pub fn is_denylisted(env: Env, user: Address) -> bool {
        env.storage().persistent().has(&Key::Denylist(user))
    }

    pub fn set_user_tier(env: Env, user: Address, tier: KycTier) -> Result<(), ComplianceError> {
        require_admin(&env)?;
        set_persistent(&env, &Key::UserTier(user), &tier);
        extend_instance(&env);
        Ok(())
    }

    pub fn set_tier_caps(env: Env, tier0: i128, tier1: i128) -> Result<(), ComplianceError> {
        require_admin(&env)?;
        if tier0 <= 0 || tier1 < tier0 {
            return Err(ComplianceError::InvalidAmount);
        }
        env.storage().instance().set(&Key::Caps, &(tier0, tier1));
        extend_instance(&env);
        Ok(())
    }

    pub fn set_paused(env: Env, paused: bool) -> Result<(), ComplianceError> {
        require_admin(&env)?;
        env.storage().instance().set(&Key::Paused, &paused);
        extend_instance(&env);
        Ok(())
    }

    pub fn get_remaining_24h_limit(env: Env, user: Address) -> Result<i128, ComplianceError> {
        let (_, remaining, _) = volume(&env, &user)?;
        Ok(remaining)
    }

    pub fn pre_check_intent(
        env: Env,
        escrow_caller: Address,
        user: Address,
        usdc_amount: i128,
    ) -> Result<(), ComplianceError> {
        require_escrow(&env, &escrow_caller)?;
        check(&env, &user, usdc_amount)?;
        Ok(())
    }

    pub fn record_settlement(
        env: Env,
        escrow_caller: Address,
        user: Address,
        usdc_amount: i128,
        claim_id: BytesN<32>,
        viewing_key_commitment: Option<BytesN<32>>,
    ) -> Result<(), ComplianceError> {
        require_escrow(&env, &escrow_caller)?;
        let (mut state, remaining, tier) = check(&env, &user, usdc_amount)?;
        state.curr_bucket_vol = state
            .curr_bucket_vol
            .checked_add(usdc_amount)
            .ok_or(ComplianceError::MathOverflow)?;
        set_persistent(&env, &Key::RollingVolume(user.clone()), &state);
        touch_persistent(&env, &Key::UserTier(user.clone()));
        if let Some(commitment) = viewing_key_commitment {
            set_persistent(&env, &Key::AuditCommitment(claim_id.clone()), &commitment);
        }
        extend_instance(&env);
        SettlementRecorded {
            user,
            usdc_amount,
            tier: tier as u32,
            remaining_cap: remaining - usdc_amount,
            claim_id,
        }
        .publish(&env);
        Ok(())
    }
}

fn check(
    env: &Env,
    user: &Address,
    amount: i128,
) -> Result<(RollingVolumeState, i128, KycTier), ComplianceError> {
    if amount <= 0 {
        return Err(ComplianceError::InvalidAmount);
    }
    if env.storage().instance().get(&Key::Paused).unwrap_or(false) {
        return Err(ComplianceError::PolicyPaused);
    }
    if CompliancePolicyContract::is_denylisted(env.clone(), user.clone()) {
        return Err(ComplianceError::DenylistedAddress);
    }
    let result = volume(env, user)?;
    if amount > result.1 {
        return Err(ComplianceError::VolumeCapExceeded);
    }
    Ok(result)
}

fn volume(
    env: &Env,
    user: &Address,
) -> Result<(RollingVolumeState, i128, KycTier), ComplianceError> {
    let (tier0, tier1): (i128, i128) = env
        .storage()
        .instance()
        .get(&Key::Caps)
        .ok_or(ComplianceError::Unauthorized)?;
    let now = env.ledger().timestamp();
    let bucket_id = now / WINDOW;
    let persistent = env.storage().persistent();
    let tier = persistent
        .get(&Key::UserTier(user.clone()))
        .unwrap_or(KycTier::Tier0);
    let mut state = RollingVolumeState {
        bucket_id,
        prev_bucket_vol: 0,
        curr_bucket_vol: 0,
    };
    if let Some(saved) = persistent.get::<_, RollingVolumeState>(&Key::RollingVolume(user.clone()))
    {
        if saved.bucket_id == bucket_id {
            state = saved;
        } else if saved.bucket_id.checked_add(1) == Some(bucket_id) {
            state.prev_bucket_vol = saved.curr_bucket_vol;
        }
    }
    let weight = i128::from(((WINDOW - now % WINDOW) * 10_000) / WINDOW);
    // Divide first to avoid overflowing when admin-configured caps are large.
    let prev = state.prev_bucket_vol;
    let weighted = (prev / 10_000) * weight + (prev % 10_000) * weight / 10_000;
    let used = weighted
        .checked_add(state.curr_bucket_vol)
        .ok_or(ComplianceError::MathOverflow)?;
    let limit = match tier {
        KycTier::Tier0 => tier0,
        KycTier::Tier1 => tier1,
    };
    Ok((state, (limit - used).max(0), tier))
}

fn require_admin(env: &Env) -> Result<Address, ComplianceError> {
    let admin: Address = env
        .storage()
        .instance()
        .get(&Key::Admin)
        .ok_or(ComplianceError::Unauthorized)?;
    admin.require_auth();
    Ok(admin)
}

fn require_escrow(env: &Env, caller: &Address) -> Result<(), ComplianceError> {
    let configured: Option<Address> = env.storage().instance().get(&Key::AuthorizedEscrow);
    if configured.as_ref() != Some(caller) {
        return Err(ComplianceError::Unauthorized);
    }
    caller.require_auth();
    Ok(())
}

fn set_persistent<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(env: &Env, key: &Key, value: &V) {
    env.storage().persistent().set(key, value);
    touch_persistent(env, key);
}

fn touch_persistent(env: &Env, key: &Key) {
    let storage = env.storage().persistent();
    if storage.has(key) {
        let ttl = TTL.min(env.storage().max_ttl());
        storage.extend_ttl(key, THRESHOLD.min(ttl), ttl);
    }
}

fn extend_instance(env: &Env) {
    let ttl = TTL.min(env.storage().max_ttl());
    env.storage().instance().extend_ttl(THRESHOLD.min(ttl), ttl);
}

#[cfg(test)]
mod tests;
