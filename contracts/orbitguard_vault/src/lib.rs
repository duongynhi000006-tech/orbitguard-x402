// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![deny(warnings)]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, BytesN, Env,
};

const STROOPS_PER_XLM: i128 = 10_000_000;
const BPS_SCALE: i128 = 10_000;
const SECONDS_PER_DAY: u64 = 86_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND: u32 = 120_960;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum OrbitError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    ContractPaused = 3,
    InvalidPolicyBounds = 4,
    MerchantNotApproved = 5,
    MerchantTxCapExceeded = 6,
    PerTxCapExceeded = 7,
    DailyCapExceeded = 8,
    InvoiceExpired = 9,
    InvoiceReplay = 10,
    OracleNotConfigured = 11,
    OracleStale = 12,
    OracleDeviationExceeded = 13,
    OracleInvalidPrice = 14,
    SlippageExceeded = 15,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub agent: Address,
    pub oracle_updater: Address,
    pub token: Address,
    pub daily_cap_stroops: i128,
    pub per_tx_cap_stroops: i128,
    pub max_oracle_staleness_sec: u64,
    pub max_oracle_deviation_bps: u32,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantPolicy {
    pub approved: bool,
    pub max_per_call_stroops: i128,
    pub total_received_stroops: i128,
    pub settlement_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleSnapshot {
    pub reflector_usd_micro: i128,
    pub redstone_usd_micro: i128,
    pub chainlink_usd_micro: i128,
    pub median_usd_micro: i128,
    pub spread_bps: u32,
    pub updated_at_sec: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailySpendWindow {
    pub day_epoch: u64,
    pub spent_stroops: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementReceipt {
    pub receipt_seq: u64,
    pub invoice_id: BytesN<32>,
    pub merchant: Address,
    pub rail_mode: u32,
    pub usd_micro: i128,
    pub settled_stroops: i128,
    pub oracle_median_usd_micro: i128,
    pub oracle_spread_bps: u32,
    pub ledger_seq: u32,
    pub timestamp_sec: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultMetrics {
    pub total_settled_stroops: i128,
    pub total_settled_usd_micro: i128,
    pub x402_count: u64,
    pub mpp_count: u64,
    pub current_day_epoch: u64,
    pub current_day_spent_stroops: i128,
    pub daily_remaining_stroops: i128,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    Oracle,
    DailyWindow,
    Metrics,
    Merchant(Address),
    Invoice(BytesN<32>),
    ReceiptSeq(u64),
}

fn median_and_spread_bps(p0: i128, p1: i128, p2: i128) -> Result<(i128, u32), OrbitError> {
    if p0 <= 0 || p1 <= 0 || p2 <= 0 {
        return Err(OrbitError::OracleInvalidPrice);
    }
    let mut a = [p0, p1, p2];
    if a[0] > a[1] {
        a.swap(0, 1);
    }
    if a[1] > a[2] {
        a.swap(1, 2);
    }
    if a[0] > a[1] {
        a.swap(0, 1);
    }
    let med = a[1];
    let diff = a[2]
        .checked_sub(a[0])
        .ok_or(OrbitError::OracleInvalidPrice)?;
    let num = diff
        .checked_mul(BPS_SCALE)
        .ok_or(OrbitError::OracleInvalidPrice)?;
    let bps_i128 = num / med;
    let bps = u32::try_from(bps_i128).map_err(|_| OrbitError::OracleDeviationExceeded)?;
    Ok((med, bps))
}

fn ceiling_usd_to_stroops(usd_micro: i128, median_usd_micro: i128) -> Result<i128, OrbitError> {
    if usd_micro <= 0 {
        return Err(OrbitError::InvalidPolicyBounds);
    }
    if median_usd_micro <= 0 {
        return Err(OrbitError::OracleInvalidPrice);
    }
    let num = usd_micro
        .checked_mul(STROOPS_PER_XLM)
        .ok_or(OrbitError::InvalidPolicyBounds)?
        .checked_add(median_usd_micro - 1)
        .ok_or(OrbitError::InvalidPolicyBounds)?;
    Ok(num / median_usd_micro)
}

#[contract]
pub struct OrbitGuardVault;

#[contractimpl]
impl OrbitGuardVault {
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        env: Env,
        owner: Address,
        agent: Address,
        oracle_updater: Address,
        token: Address,
        daily_cap_stroops: i128,
        per_tx_cap_stroops: i128,
        max_oracle_staleness_sec: u64,
        max_oracle_deviation_bps: u32,
    ) -> Result<(), OrbitError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(OrbitError::AlreadyInitialized);
        }
        owner.require_auth();
        if daily_cap_stroops <= 0
            || per_tx_cap_stroops <= 0
            || per_tx_cap_stroops > daily_cap_stroops
            || max_oracle_staleness_sec == 0
            || max_oracle_deviation_bps == 0
            || max_oracle_deviation_bps > 5_000
        {
            return Err(OrbitError::InvalidPolicyBounds);
        }
        let cfg = VaultConfig {
            owner,
            agent,
            oracle_updater,
            token,
            daily_cap_stroops,
            per_tx_cap_stroops,
            max_oracle_staleness_sec,
            max_oracle_deviation_bps,
            paused: false,
        };
        let day_epoch = env.ledger().timestamp() / SECONDS_PER_DAY;
        let win = DailySpendWindow {
            day_epoch,
            spent_stroops: 0,
        };
        let met = VaultMetrics {
            total_settled_stroops: 0,
            total_settled_usd_micro: 0,
            x402_count: 0,
            mpp_count: 0,
            current_day_epoch: day_epoch,
            current_day_spent_stroops: 0,
            daily_remaining_stroops: daily_cap_stroops,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::DailyWindow, &win);
        env.storage().instance().set(&DataKey::Metrics, &met);
        env.storage()
            .instance()
            .extend_ttl(PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        Ok(())
    }

    pub fn set_paused(env: Env, paused_flag: u32) -> Result<(), OrbitError> {
        let mut cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        cfg.owner.require_auth();
        cfg.paused = paused_flag != 0;
        env.storage().instance().set(&DataKey::Config, &cfg);
        Ok(())
    }

    pub fn rotate_agent(
        env: Env,
        new_agent: Address,
        daily_cap_stroops: i128,
        per_tx_cap_stroops: i128,
    ) -> Result<(), OrbitError> {
        let mut cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        cfg.owner.require_auth();
        if daily_cap_stroops <= 0
            || per_tx_cap_stroops <= 0
            || per_tx_cap_stroops > daily_cap_stroops
        {
            return Err(OrbitError::InvalidPolicyBounds);
        }
        cfg.agent = new_agent;
        cfg.daily_cap_stroops = daily_cap_stroops;
        cfg.per_tx_cap_stroops = per_tx_cap_stroops;
        env.storage().instance().set(&DataKey::Config, &cfg);
        Ok(())
    }

    pub fn set_merchant(
        env: Env,
        merchant: Address,
        max_per_call_stroops: i128,
        approved_flag: u32,
    ) -> Result<MerchantPolicy, OrbitError> {
        let cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        cfg.owner.require_auth();
        let approved = approved_flag != 0;
        if approved && (max_per_call_stroops <= 0 || max_per_call_stroops > cfg.per_tx_cap_stroops) {
            return Err(OrbitError::InvalidPolicyBounds);
        }
        let key = DataKey::Merchant(merchant);
        let prev: Option<MerchantPolicy> = env.storage().persistent().get(&key);
        let pol = match prev {
            Some(mut p) => {
                p.approved = approved;
                p.max_per_call_stroops = max_per_call_stroops;
                p
            }
            None => MerchantPolicy {
                approved,
                max_per_call_stroops,
                total_received_stroops: 0,
                settlement_count: 0,
            },
        };
        env.storage().persistent().set(&key, &pol);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        Ok(pol)
    }

    pub fn push_oracle_quotes(
        env: Env,
        reflector_usd_micro: i128,
        redstone_usd_micro: i128,
        chainlink_usd_micro: i128,
    ) -> Result<OracleSnapshot, OrbitError> {
        let cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        cfg.oracle_updater.require_auth();
        let (median, spread_bps) = median_and_spread_bps(
            reflector_usd_micro,
            redstone_usd_micro,
            chainlink_usd_micro,
        )?;
        if spread_bps > cfg.max_oracle_deviation_bps {
            return Err(OrbitError::OracleDeviationExceeded);
        }
        let snap = OracleSnapshot {
            reflector_usd_micro,
            redstone_usd_micro,
            chainlink_usd_micro,
            median_usd_micro: median,
            spread_bps,
            updated_at_sec: env.ledger().timestamp(),
        };
        env.storage().instance().set(&DataKey::Oracle, &snap);
        env.storage()
            .instance()
            .extend_ttl(PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        Ok(snap)
    }

    pub fn quote_usd_to_stroops(env: Env, usd_micro: i128) -> Result<i128, OrbitError> {
        let cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        let snap: OracleSnapshot = env
            .storage()
            .instance()
            .get(&DataKey::Oracle)
            .ok_or(OrbitError::OracleNotConfigured)?;
        let now = env.ledger().timestamp();
        if now < snap.updated_at_sec
            || (now - snap.updated_at_sec) > cfg.max_oracle_staleness_sec
        {
            return Err(OrbitError::OracleStale);
        }
        if snap.spread_bps > cfg.max_oracle_deviation_bps {
            return Err(OrbitError::OracleDeviationExceeded);
        }
        ceiling_usd_to_stroops(usd_micro, snap.median_usd_micro)
    }

    pub fn settle_payment(
        env: Env,
        merchant: Address,
        invoice_id: BytesN<32>,
        usd_micro: i128,
        max_slippage_stroops: i128,
        expires_ledger: u32,
        rail_mode: u32,
    ) -> Result<SettlementReceipt, OrbitError> {
        let cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        if cfg.paused {
            return Err(OrbitError::ContractPaused);
        }
        cfg.agent.require_auth();

        let cur_ledger = env.ledger().sequence();
        if cur_ledger > expires_ledger {
            return Err(OrbitError::InvoiceExpired);
        }
        let inv_key = DataKey::Invoice(invoice_id.clone());
        if env.storage().persistent().has(&inv_key) {
            return Err(OrbitError::InvoiceReplay);
        }

        let merch_key = DataKey::Merchant(merchant.clone());
        let mut merch: MerchantPolicy = env
            .storage()
            .persistent()
            .get(&merch_key)
            .ok_or(OrbitError::MerchantNotApproved)?;
        if !merch.approved {
            return Err(OrbitError::MerchantNotApproved);
        }

        let snap: OracleSnapshot = env
            .storage()
            .instance()
            .get(&DataKey::Oracle)
            .ok_or(OrbitError::OracleNotConfigured)?;
        let now = env.ledger().timestamp();
        if now < snap.updated_at_sec
            || (now - snap.updated_at_sec) > cfg.max_oracle_staleness_sec
        {
            return Err(OrbitError::OracleStale);
        }
        if snap.spread_bps > cfg.max_oracle_deviation_bps {
            return Err(OrbitError::OracleDeviationExceeded);
        }

        let stroops = ceiling_usd_to_stroops(usd_micro, snap.median_usd_micro)?;
        if stroops > max_slippage_stroops {
            return Err(OrbitError::SlippageExceeded);
        }
        if stroops > merch.max_per_call_stroops {
            return Err(OrbitError::MerchantTxCapExceeded);
        }
        if stroops > cfg.per_tx_cap_stroops {
            return Err(OrbitError::PerTxCapExceeded);
        }

        let day_epoch = now / SECONDS_PER_DAY;
        let mut win: DailySpendWindow = env
            .storage()
            .instance()
            .get(&DataKey::DailyWindow)
            .unwrap_or(DailySpendWindow {
                day_epoch,
                spent_stroops: 0,
            });
        if win.day_epoch != day_epoch {
            win.day_epoch = day_epoch;
            win.spent_stroops = 0;
        }
        let next_spent = win
            .spent_stroops
            .checked_add(stroops)
            .ok_or(OrbitError::DailyCapExceeded)?;
        if next_spent > cfg.daily_cap_stroops {
            return Err(OrbitError::DailyCapExceeded);
        }
        win.spent_stroops = next_spent;

        let mut met: VaultMetrics = env
            .storage()
            .instance()
            .get(&DataKey::Metrics)
            .ok_or(OrbitError::NotInitialized)?;
        let seq = met
            .x402_count
            .checked_add(met.mpp_count)
            .ok_or(OrbitError::InvalidPolicyBounds)?
            .checked_add(1)
            .ok_or(OrbitError::InvalidPolicyBounds)?;
        met.total_settled_stroops = met
            .total_settled_stroops
            .checked_add(stroops)
            .ok_or(OrbitError::DailyCapExceeded)?;
        met.total_settled_usd_micro = met
            .total_settled_usd_micro
            .checked_add(usd_micro)
            .ok_or(OrbitError::DailyCapExceeded)?;
        if rail_mode == 1 {
            met.mpp_count += 1;
        } else {
            met.x402_count += 1;
        }
        met.current_day_epoch = day_epoch;
        met.current_day_spent_stroops = next_spent;
        met.daily_remaining_stroops = cfg.daily_cap_stroops - next_spent;

        merch.total_received_stroops = merch
            .total_received_stroops
            .checked_add(stroops)
            .ok_or(OrbitError::DailyCapExceeded)?;
        merch.settlement_count += 1;

        let receipt = SettlementReceipt {
            receipt_seq: seq,
            invoice_id,
            merchant: merchant.clone(),
            rail_mode,
            usd_micro,
            settled_stroops: stroops,
            oracle_median_usd_micro: snap.median_usd_micro,
            oracle_spread_bps: snap.spread_bps,
            ledger_seq: cur_ledger,
            timestamp_sec: now,
        };

        let seq_key = DataKey::ReceiptSeq(seq);
        env.storage().persistent().set(&inv_key, &receipt);
        env.storage().persistent().set(&seq_key, &receipt);
        env.storage().persistent().set(&merch_key, &merch);
        env.storage()
            .persistent()
            .extend_ttl(&inv_key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        env.storage()
            .persistent()
            .extend_ttl(&seq_key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        env.storage()
            .persistent()
            .extend_ttl(&merch_key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        env.storage().instance().set(&DataKey::DailyWindow, &win);
        env.storage().instance().set(&DataKey::Metrics, &met);
        env.storage()
            .instance()
            .extend_ttl(PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);

        let tk = token::Client::new(&env, &cfg.token);
        tk.transfer(&env.current_contract_address(), &merchant, &stroops);

        Ok(receipt)
    }

    pub fn get_config(env: Env) -> Result<VaultConfig, OrbitError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)
    }

    pub fn get_oracle(env: Env) -> Result<OracleSnapshot, OrbitError> {
        env.storage()
            .instance()
            .get(&DataKey::Oracle)
            .ok_or(OrbitError::OracleNotConfigured)
    }

    pub fn get_merchant(env: Env, merchant: Address) -> Result<MerchantPolicy, OrbitError> {
        env.storage()
            .persistent()
            .get(&DataKey::Merchant(merchant))
            .ok_or(OrbitError::MerchantNotApproved)
    }

    pub fn get_receipt(env: Env, invoice_id: BytesN<32>) -> Result<SettlementReceipt, OrbitError> {
        env.storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
            .ok_or(OrbitError::NotInitialized)
    }

    pub fn get_receipt_by_seq(env: Env, seq: u64) -> Result<SettlementReceipt, OrbitError> {
        env.storage()
            .persistent()
            .get(&DataKey::ReceiptSeq(seq))
            .ok_or(OrbitError::NotInitialized)
    }

    pub fn get_metrics(env: Env) -> Result<VaultMetrics, OrbitError> {
        let cfg: VaultConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)?;
        let mut met: VaultMetrics = env
            .storage()
            .instance()
            .get(&DataKey::Metrics)
            .ok_or(OrbitError::NotInitialized)?;
        let day_epoch = env.ledger().timestamp() / SECONDS_PER_DAY;
        if met.current_day_epoch != day_epoch {
            met.current_day_epoch = day_epoch;
            met.current_day_spent_stroops = 0;
            met.daily_remaining_stroops = cfg.daily_cap_stroops;
        }
        Ok(met)
    }
}

#[cfg(test)]
mod test;
