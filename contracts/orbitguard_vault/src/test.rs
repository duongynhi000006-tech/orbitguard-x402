// SPDX-License-Identifier: Apache-2.0
use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{token, Address, BytesN, Env};

struct Fixture {
    env: Env,
    vault_id: Address,
    token_id: Address,
    owner: Address,
    agent: Address,
    oracle_updater: Address,
    merchant: Address,
}

fn setup_fixture() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_797_364_800;
        li.sequence_number = 500;
    });

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let oracle_updater = Address::generate(&env);
    let merchant = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let vault_id = env.register(OrbitGuardVault, ());

    let sac_admin = token::StellarAssetClient::new(&env, &token_id);
    sac_admin.mint(&vault_id, &1_000_000_000); // 100 XLM

    let client = OrbitGuardVaultClient::new(&env, &vault_id);
    client.init(
        &owner,
        &agent,
        &oracle_updater,
        &token_id,
        &500_000_000, // 50 XLM daily cap
        &100_000_000, // 10 XLM per-tx cap
        &120,         // 120s oracle staleness max
        &250,         // 250 bps (2.5%) max oracle dispersion
    );
    client.push_oracle_quotes(&420_000, &421_200, &419_400); // median = $0.4200, spread = 42 bps
    client.set_merchant(&merchant, &50_000_000, &1); // 5 XLM max per call

    Fixture {
        env,
        vault_id,
        token_id,
        owner,
        agent,
        oracle_updater,
        merchant,
    }
}

#[test]
fn test_01_init_and_double_init_rejected() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let cfg = client.get_config();
    assert_eq!(cfg.daily_cap_stroops, 500_000_000);
    assert_eq!(cfg.per_tx_cap_stroops, 100_000_000);
    assert!(!cfg.paused);

    let dup = client.try_init(
        &fx.owner,
        &fx.agent,
        &fx.oracle_updater,
        &fx.token_id,
        &500_000_000,
        &100_000_000,
        &120,
        &250,
    );
    assert_eq!(dup, Err(Ok(OrbitError::AlreadyInitialized)));
}

#[test]
fn test_02_three_oracle_median_and_ceiling_quote() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let snap = client.get_oracle();
    assert_eq!(snap.median_usd_micro, 420_000);
    assert_eq!(snap.spread_bps, 42);
    // $0.84 USD at $0.42/XLM = 2.0000000 XLM = 20,000,000 stroops
    assert_eq!(client.quote_usd_to_stroops(&840_000), 20_000_000);
    // Non-divisible $0.10 USD -> ceil(1,000,000_000_000 / 420,000) = 2,380,953 stroops
    assert_eq!(client.quote_usd_to_stroops(&100_000), 2_380_953);
}

#[test]
fn test_03_x402_and_mpp_happy_path_sac_transfer_and_metrics() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let tk = token::Client::new(&fx.env, &fx.token_id);

    let inv1 = BytesN::from_array(&fx.env, &[1u8; 32]);
    let r1 = client.settle_payment(&fx.merchant, &inv1, &840_000, &25_000_000, &600, &0);
    assert_eq!(r1.settled_stroops, 20_000_000);
    assert_eq!(r1.receipt_seq, 1);
    assert_eq!(tk.balance(&fx.merchant), 20_000_000);

    let inv2 = BytesN::from_array(&fx.env, &[2u8; 32]);
    let r2 = client.settle_payment(&fx.merchant, &inv2, &210_000, &10_000_000, &600, &1);
    assert_eq!(r2.settled_stroops, 5_000_000);
    assert_eq!(r2.receipt_seq, 2);
    assert_eq!(tk.balance(&fx.merchant), 25_000_000);

    let met = client.get_metrics();
    assert_eq!(met.x402_count, 1);
    assert_eq!(met.mpp_count, 1);
    assert_eq!(met.total_settled_stroops, 25_000_000);
    assert_eq!(met.daily_remaining_stroops, 475_000_000);
    assert_eq!(client.get_receipt(&inv1), r1);
    assert_eq!(client.get_receipt_by_seq(&2), r2);
}

#[test]
fn test_04_unapproved_and_revoked_merchant_rejected() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let rogue = Address::generate(&fx.env);
    let inv = BytesN::from_array(&fx.env, &[3u8; 32]);
    assert_eq!(
        client.try_settle_payment(&rogue, &inv, &420_000, &20_000_000, &600, &0),
        Err(Ok(OrbitError::MerchantNotApproved))
    );

    client.set_merchant(&fx.merchant, &50_000_000, &0);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &420_000, &20_000_000, &600, &0),
        Err(Ok(OrbitError::MerchantNotApproved))
    );
}

#[test]
fn test_05_invoice_replay_and_expired_quote_rejected() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let inv = BytesN::from_array(&fx.env, &[4u8; 32]);
    client.settle_payment(&fx.merchant, &inv, &420_000, &15_000_000, &500, &0);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &420_000, &15_000_000, &600, &0),
        Err(Ok(OrbitError::InvoiceReplay))
    );

    let inv_exp = BytesN::from_array(&fx.env, &[5u8; 32]);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv_exp, &420_000, &15_000_000, &499, &0),
        Err(Ok(OrbitError::InvoiceExpired))
    );
}

#[test]
fn test_06_merchant_cap_per_tx_cap_and_slippage_enforced() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    let inv = BytesN::from_array(&fx.env, &[6u8; 32]);

    // Slippage guard: quote needs 10,000,000 stroops, caller capped at 9,999,999
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &420_000, &9_999_999, &600, &0),
        Err(Ok(OrbitError::SlippageExceeded))
    );

    // Merchant cap is 5 XLM (50,000,000 stroops); $2.52 -> 6 XLM -> MerchantTxCapExceeded
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &2_520_000, &100_000_000, &600, &0),
        Err(Ok(OrbitError::MerchantTxCapExceeded))
    );

    // Raise merchant cap to 10 XLM, then try $5.04 -> 12 XLM (> 10 XLM per_tx_cap) -> PerTxCapExceeded
    client.set_merchant(&fx.merchant, &100_000_000, &1);
    client.rotate_agent(&fx.agent, &500_000_000, &80_000_000);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &3_780_000, &200_000_000, &600, &0),
        Err(Ok(OrbitError::PerTxCapExceeded))
    );
}

#[test]
fn test_07_rolling_daily_cap_and_utc_day_rollover_recovery() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    client.set_merchant(&fx.merchant, &100_000_000, &1);

    // 5 payments of 10 XLM ($4.20 each) = 50 XLM exact daily cap
    for k in 0..5u8 {
        let inv = BytesN::from_array(&fx.env, &[10 + k; 32]);
        client.settle_payment(&fx.merchant, &inv, &4_200_000, &100_000_000, &600, &0);
    }

    let inv_over = BytesN::from_array(&fx.env, &[20u8; 32]);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv_over, &420_000, &100_000_000, &600, &0),
        Err(Ok(OrbitError::DailyCapExceeded))
    );

    // Advance ledger by +86,400s (next UTC day) and refresh oracle
    fx.env.ledger().with_mut(|li| {
        li.timestamp += 86_400;
    });
    client.push_oracle_quotes(&420_000, &420_500, &419_800);
    let rec = client.settle_payment(&fx.merchant, &inv_over, &420_000, &100_000_000, &600, &0);
    assert_eq!(rec.settled_stroops, 10_000_000);
}

#[test]
fn test_08_oracle_dispersion_and_staleness_circuit_breakers() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);

    // Manipulated 3rd feed: 420_000 vs 450_000 -> spread = 30000*10000/420000 = 714 bps > 250 bps
    assert_eq!(
        client.try_push_oracle_quotes(&420_000, &420_500, &450_000),
        Err(Ok(OrbitError::OracleDeviationExceeded))
    );
    assert_eq!(
        client.try_push_oracle_quotes(&0, &420_000, &420_000),
        Err(Ok(OrbitError::OracleInvalidPrice))
    );

    // Advance time past 120s staleness window
    fx.env.ledger().with_mut(|li| {
        li.timestamp += 121;
    });
    let inv = BytesN::from_array(&fx.env, &[30u8; 32]);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &420_000, &20_000_000, &600, &0),
        Err(Ok(OrbitError::OracleStale))
    );
}

#[test]
fn test_09_pause_circuit_breaker_and_agent_rotation() {
    let fx = setup_fixture();
    let client = OrbitGuardVaultClient::new(&fx.env, &fx.vault_id);
    client.set_paused(&1);

    let inv = BytesN::from_array(&fx.env, &[40u8; 32]);
    assert_eq!(
        client.try_settle_payment(&fx.merchant, &inv, &420_000, &20_000_000, &600, &0),
        Err(Ok(OrbitError::ContractPaused))
    );

    client.set_paused(&0);
    let new_agent = Address::generate(&fx.env);
    client.rotate_agent(&new_agent, &600_000_000, &120_000_000);
    let cfg = client.get_config();
    assert_eq!(cfg.agent, new_agent);
    assert_eq!(cfg.daily_cap_stroops, 600_000_000);
}
