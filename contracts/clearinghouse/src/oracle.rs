//! RedStone live price feed client & on-chain execution collar computation.
//! Enforces strict provider freshness via `min(package_timestamp, write_timestamp)` AND
//! rejects future-skewed timestamps exceeding `now_sec + MAX_ORACLE_FUTURE_SKEW_SEC` (+300s).

use crate::types::{
    ClearinghouseConfig, LiveCollar, OraclePriceMode, VeilError, MAX_ORACLE_FUTURE_SKEW_SEC,
    PRICE_SCALE, REDSTONE_DECIMALS_SCALE,
};
use soroban_sdk::{contractclient, contracttype, Env, String, U256};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedStonePriceData {
    pub package_timestamp: u64,
    pub price: U256,
    pub write_timestamp: u64,
}

#[allow(dead_code)]
#[contractclient(name = "RedStoneClient")]
pub trait RedStoneOracleInterface {
    fn read_price_data_for_feed(env: Env, feed_id: String) -> RedStonePriceData;
}

/// Read the live RedStone price feed, verify strict provider freshness & bounded future skew,
/// convert to 7-decimal PRICE_SCALE, and compute the [min_price, max_price] on-chain execution collar.
pub fn fetch_live_collar(env: &Env, cfg: &ClearinghouseConfig) -> Result<LiveCollar, VeilError> {
    let client = RedStoneClient::new(env, &cfg.oracle);
    let data = client.read_price_data_for_feed(&cfg.oracle_feed_id);

    let raw_u128 = data
        .price
        .to_u128()
        .ok_or(VeilError::OraclePriceUnavailable)?;
    if raw_u128 == 0 || data.package_timestamp == 0 || data.write_timestamp == 0 {
        return Err(VeilError::OraclePriceUnavailable);
    }

    let now_sec = env.ledger().timestamp();
    let effective_ts_sec = core::cmp::min(data.package_timestamp, data.write_timestamp) / 1000;
    let max_ts_sec = core::cmp::max(data.package_timestamp, data.write_timestamp) / 1000;

    // Reject future-skewed oracle timestamps (> +300s ahead of ledger time).
    if effective_ts_sec > now_sec.saturating_add(MAX_ORACLE_FUTURE_SKEW_SEC)
        || max_ts_sec > now_sec.saturating_add(MAX_ORACLE_FUTURE_SKEW_SEC)
    {
        return Err(VeilError::InvalidOracleTimestamp);
    }

    // Strict freshness check using the earlier of provider-signed package_timestamp and on-chain write_timestamp.
    if now_sec > effective_ts_sec.saturating_add(cfg.max_oracle_age_sec) {
        return Err(VeilError::OraclePriceStale);
    }

    let fair_u128 = match cfg.oracle_mode {
        OraclePriceMode::InverseUsd => {
            let numerator = REDSTONE_DECIMALS_SCALE
                .checked_mul(PRICE_SCALE)
                .ok_or(VeilError::OraclePriceUnavailable)?;
            numerator / raw_u128
        }
        OraclePriceMode::DirectUsd => {
            let numerator = raw_u128
                .checked_mul(PRICE_SCALE)
                .ok_or(VeilError::OraclePriceUnavailable)?;
            numerator / REDSTONE_DECIMALS_SCALE
        }
    };

    if fair_u128 == 0 || fair_u128 > u64::MAX as u128 {
        return Err(VeilError::OraclePriceUnavailable);
    }

    let spread = cfg.max_spread_bps as u128;
    let min_u128 = (fair_u128 * (10_000u128 - spread)) / 10_000u128;
    let max_u128 = (fair_u128 * (10_000u128 + spread)) / 10_000u128;
    if max_u128 > u64::MAX as u128 {
        return Err(VeilError::OraclePriceUnavailable);
    }

    Ok(LiveCollar {
        raw_oracle_price: data.price,
        oracle_write_ts_ms: data.write_timestamp,
        oracle_package_ts_ms: data.package_timestamp,
        fair_price: fair_u128 as u64,
        min_price: min_u128 as u64,
        max_price: max_u128 as u64,
    })
}
