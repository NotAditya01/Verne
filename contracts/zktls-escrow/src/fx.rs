use soroban_sdk::{contractclient, contracttype, symbol_short, Address, Env, Symbol};

use crate::{EscrowError, LpOffer};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OraclePairConfig {
    pub oracle: Address,
    pub asset_symbol: Symbol,
    pub is_usd_per_unit: bool,
    pub fixed_parity_1e14: i128,
    pub max_staleness_secs: u64,
}

#[contracttype]
#[derive(Clone)]
pub enum Sep40Asset {
    Stellar(Address),
    Other(Symbol),
}

#[contracttype]
#[derive(Clone)]
pub struct Sep40PriceData {
    pub price: i128,
    pub timestamp: u64,
}

#[contractclient(name = "OracleClient")]
pub trait Sep40 {
    fn decimals(env: Env) -> u32;
    fn lastprice(env: Env, asset: Sep40Asset) -> Option<Sep40PriceData>;
}

pub(crate) fn quote(
    env: &Env,
    offer: &LpOffer,
    amount: i128,
    config: &OraclePairConfig,
) -> Result<(i128, i128), EscrowError> {
    use EscrowError::*;
    let (price, decimals) =
        if config.asset_symbol == symbol_short!("USD") && config.fixed_parity_1e14 > 0 {
            (config.fixed_parity_1e14, 14)
        } else {
            let oracle = OracleClient::new(env, &config.oracle);
            let decimals = match oracle.try_decimals() {
                Ok(Ok(value)) => value,
                _ => return Err(OraclePriceMissing),
            };
            let data = match oracle.try_lastprice(&Sep40Asset::Other(config.asset_symbol.clone())) {
                Ok(Ok(Some(data))) => data,
                _ => return Err(OraclePriceMissing),
            };
            let now = env.ledger().timestamp();
            if data.timestamp > now || now - data.timestamp > config.max_staleness_secs {
                return Err(StaleOraclePrice);
            }
            (data.price, decimals)
        };
    if price <= 0 {
        return Err(OraclePriceMissing);
    }
    let scale = 10_i128.checked_pow(decimals).ok_or(MathOverflow)?;
    let fiat_rate = if config.is_usd_per_unit {
        scale.checked_mul(scale).ok_or(MathOverflow)? / price
    } else {
        price
    };
    let rate = fiat_rate
        .checked_mul(10_000 + i128::from(offer.spread_bps))
        .ok_or(MathOverflow)?
        / 10_000;
    if rate <= 0 {
        return Err(OraclePriceMissing);
    }
    let rate_1e7 = rate.checked_mul(10_000_000).ok_or(MathOverflow)? / scale;
    if rate_1e7 < offer.min_fiat_rate_1e7 {
        return Err(LpFloorBreached);
    }
    let denominator = 100_000_i128.checked_mul(scale).ok_or(MathOverflow)?;
    let numerator = amount.checked_mul(rate).ok_or(MathOverflow)?;
    let cents = numerator / denominator + i128::from(numerator % denominator != 0);
    Ok((cents, price))
}
