extern crate std;

use crate::oracle::RedStonePriceData;
use crate::{
    build_cancel_quote_msg, build_commit_quote_msg, build_withdraw_msg, DeskOnboardingItem,
    Groth16Proof, Groth16Vk, OraclePriceMode, SettlementPublicInputs, Veil30Clearinghouse,
    Veil30ClearinghouseClient, VeilError, CTX_CANCEL, CTX_QUOTE, CTX_WITHDRAW,
};
use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};
use serde_json::Value;
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Bn254G2Affine};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger, MuxedAddress as _},
    token, Address, Bytes, BytesN, Env, MuxedAddress, String, Vec, U256,
};

const GOLDEN_JSON: &str = include_str!("../tests/golden_fixture.json");
const MIN_DEPOSIT: i128 = 10_000_000; // 1.0 token minimum anti-DoS deposit

#[contract]
pub struct MockRedStoneOracle;

#[contractimpl]
impl MockRedStoneOracle {
    pub fn set_price(env: Env, price: U256, package_ts_ms: u64, write_ts_ms: u64) {
        env.storage()
            .instance()
            .set(&0u32, &(price, package_ts_ms, write_ts_ms));
    }

    pub fn read_price_data_for_feed(env: Env, _feed_id: String) -> RedStonePriceData {
        let (price, package_timestamp, write_timestamp): (U256, u64, u64) =
            env.storage().instance().get(&0u32).unwrap();
        RedStonePriceData {
            package_timestamp,
            price,
            write_timestamp,
        }
    }
}

fn hex_u256(env: &Env, hex_str: &str) -> U256 {
    let raw = hex::decode(hex_str).unwrap();
    let arr: [u8; 32] = raw.try_into().unwrap();
    U256::from_be_bytes(env, &Bytes::from_array(env, &arr))
}

fn hex_g1(env: &Env, hex_str: &str) -> Bn254G1Affine {
    let raw = hex::decode(hex_str).unwrap();
    let arr: [u8; 64] = raw.try_into().unwrap();
    Bn254G1Affine::from_bytes(BytesN::from_array(env, &arr))
}

fn hex_g2(env: &Env, hex_str: &str) -> Bn254G2Affine {
    let raw = hex::decode(hex_str).unwrap();
    let arr: [u8; 128] = raw.try_into().unwrap();
    Bn254G2Affine::from_bytes(BytesN::from_array(env, &arr))
}

fn load_vk(env: &Env, v: &Value) -> Groth16Vk {
    let vk = &v["vk"];
    let mut ic = Vec::new(env);
    for item in vk["icHex"].as_array().unwrap() {
        ic.push_back(hex_g1(env, item.as_str().unwrap()));
    }
    Groth16Vk {
        alpha: hex_g1(env, vk["alphaHex"].as_str().unwrap()),
        beta: hex_g2(env, vk["betaHex"].as_str().unwrap()),
        gamma: hex_g2(env, vk["gammaHex"].as_str().unwrap()),
        delta: hex_g2(env, vk["deltaHex"].as_str().unwrap()),
        ic,
    }
}

fn load_proof(env: &Env, v: &Value) -> Groth16Proof {
    let p = &v["proof"];
    Groth16Proof {
        a: hex_g1(env, p["aHex"].as_str().unwrap()),
        b: hex_g2(env, p["bHex"].as_str().unwrap()),
        c: hex_g1(env, p["cHex"].as_str().unwrap()),
    }
}

fn ml_dsa_key_from_seed_hex(seed_hex: &str) -> SigningKey<MlDsa65> {
    let raw = hex::decode(seed_hex).unwrap();
    let arr: [u8; 32] = raw.try_into().unwrap();
    let seed: Seed = arr.into();
    SigningKey::<MlDsa65>::from_seed(&seed)
}

fn sign_ml_dsa(env: &Env, sk: &SigningKey<MlDsa65>, msg: &Bytes, ctx: &[u8]) -> BytesN<3309> {
    let mut msg_vec = std::vec![0u8; msg.len() as usize];
    msg.copy_into_slice(&mut msg_vec);
    let sig = sk
        .expanded_key()
        .sign_deterministic(&msg_vec, ctx)
        .expect("ml-dsa-65 sign failed");
    let enc = sig.encode();
    let arr: [u8; 3309] = enc.as_slice().try_into().unwrap();
    BytesN::from_array(env, &arr)
}

fn encode_vk_bytes(env: &Env, sk: &SigningKey<MlDsa65>) -> BytesN<1952> {
    let enc = sk.verifying_key().encode();
    let arr: [u8; 1952] = enc.as_slice().try_into().unwrap();
    BytesN::from_array(env, &arr)
}

struct TestHarness<'a> {
    env: Env,
    fixture: Value,
    contract_id: Address,
    client: Veil30ClearinghouseClient<'a>,
    quote_token: Address,
    base_token: Address,
    oracle_id: Address,
    buyer_addr: Address,
    seller_addr: Address,
    buyer_sk: SigningKey<MlDsa65>,
    seller_sk: SigningKey<MlDsa65>,
}

fn setup_harness() -> TestHarness<'static> {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().set_timestamp(1_797_304_000);

    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let admin = Address::generate(&env);
    let buyer_addr = Address::generate(&env);
    let seller_addr = Address::generate(&env);

    let quote_sac = env.register_stellar_asset_contract_v2(admin.clone());
    let base_sac = env.register_stellar_asset_contract_v2(admin.clone());
    token::StellarAssetClient::new(&env, &quote_sac.address()).mint(&buyer_addr, &5_000_000_000);
    token::StellarAssetClient::new(&env, &base_sac.address()).mint(&seller_addr, &500_000_000);

    let oracle_id = env.register(MockRedStoneOracle, ());
    let mock_price: u128 = fixture["mockOracleRawPrice"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    MockRedStoneOracleClient::new(&env, &oracle_id).set_price(
        &U256::from_u128(&env, mock_price),
        &(1_797_303_990u64 * 1000),
        &(1_797_304_000u64 * 1000),
    );

    let vk = load_vk(&env, &fixture);
    // Atomic Soroban __constructor deployment (front-run proof!)
    let contract_id = env.register(
        Veil30Clearinghouse,
        (
            admin,
            quote_sac.address(),
            base_sac.address(),
            oracle_id.clone(),
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            3600u64,
            MIN_DEPOSIT,
            vk,
        ),
    );
    let client = Veil30ClearinghouseClient::new(&env, &contract_id);

    let buyer_sk = ml_dsa_key_from_seed_hex(fixture["buyer"]["seedHex"].as_str().unwrap());
    let seller_sk = ml_dsa_key_from_seed_hex(fixture["seller"]["seedHex"].as_str().unwrap());

    assert_eq!(
        hex::encode(buyer_sk.verifying_key().encode().as_slice()),
        fixture["buyer"]["pkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(seller_sk.verifying_key().encode().as_slice()),
        fixture["seller"]["pkHex"].as_str().unwrap()
    );

    TestHarness {
        env,
        fixture,
        contract_id,
        client,
        quote_token: quote_sac.address(),
        base_token: base_sac.address(),
        oracle_id,
        buyer_addr,
        seller_addr,
        buyer_sk,
        seller_sk,
    }
}

fn prepare_committed_epoch(h: &TestHarness) -> SettlementPublicInputs {
    let env = &h.env;
    let f = &h.fixture;
    let buyer_id = f["buyer"]["deskId"].as_u64().unwrap();
    let seller_id = f["seller"]["deskId"].as_u64().unwrap();
    let epoch_id = f["epochId"].as_u64().unwrap();

    // 1. Atomic batch onboarding (2 desks + Epoch #1 in ONE Soroban tx!)
    let mut desks = Vec::new(env);
    desks.push_back(DeskOnboardingItem {
        desk_id: buyer_id,
        ml_dsa_pk: encode_vk_bytes(env, &h.buyer_sk),
    });
    desks.push_back(DeskOnboardingItem {
        desk_id: seller_id,
        ml_dsa_pk: encode_vk_bytes(env, &h.seller_sk),
    });
    let receipts = h
        .client
        .bootstrap_session(&desks, &epoch_id, &(1_797_304_000 + 600));
    let r1 = receipts.get(0).unwrap();
    let r2 = receipts.get(1).unwrap();
    assert_eq!(
        r1.pk_hash,
        hex_u256(env, f["buyer"]["pkHashHex"].as_str().unwrap())
    );
    assert_eq!(
        r2.new_asp_root,
        hex_u256(env, f["roots"]["aspRootHex"].as_str().unwrap())
    );

    // 3. CAP-84 W... deposits
    let buyer_muxed = MuxedAddress::new(h.contract_id.clone(), buyer_id);
    let seller_muxed = MuxedAddress::new(h.contract_id.clone(), seller_id);

    let d1 = h.client.deposit_margin(
        &h.buyer_addr,
        &buyer_muxed,
        &false,
        &(f["buyer"]["depositQuote"].as_i64().unwrap() as i128),
        &hex_u256(env, f["buyer"]["oldSaltHex"].as_str().unwrap()),
    );
    let d2 = h.client.deposit_margin(
        &h.seller_addr,
        &seller_muxed,
        &true,
        &(f["seller"]["depositBase"].as_i64().unwrap() as i128),
        &hex_u256(env, f["seller"]["oldSaltHex"].as_str().unwrap()),
    );
    assert_eq!(d1.leaf_index, 0);
    assert_eq!(d2.leaf_index, 1);
    assert_eq!(
        d2.new_bal_root,
        hex_u256(env, f["roots"]["oldBalRootHex"].as_str().unwrap())
    );

    // 4. CAP-87 ML-DSA-65 unlinkable quote commits into Depth-4 Quote Tree
    let b_body = hex_u256(env, f["buyer"]["quoteBodyCommHex"].as_str().unwrap());
    let s_body = hex_u256(env, f["seller"]["quoteBodyCommHex"].as_str().unwrap());

    let b_msg = env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(env, epoch_id, buyer_id, &b_body)
    });
    let s_msg = env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(env, epoch_id, seller_id, &s_body)
    });
    let b_sig = sign_ml_dsa(env, &h.buyer_sk, &b_msg, CTX_QUOTE);
    let s_sig = sign_ml_dsa(env, &h.seller_sk, &s_msg, CTX_QUOTE);

    let q1 = h.client.commit_quote(&epoch_id, &buyer_id, &b_body, &b_sig);
    let q2 = h
        .client
        .commit_quote(&epoch_id, &seller_id, &s_body, &s_sig);
    assert_eq!(q1.quote_index, 0);
    assert_eq!(q2.quote_index, 1);
    assert_eq!(
        q2.new_quote_root,
        hex_u256(env, f["roots"]["quoteRootHex"].as_str().unwrap())
    );

    SettlementPublicInputs {
        old_bal_root: hex_u256(env, f["roots"]["oldBalRootHex"].as_str().unwrap()),
        asp_root: hex_u256(env, f["roots"]["aspRootHex"].as_str().unwrap()),
        quote_root: q2.new_quote_root,
        epoch_id,
        buyer_quote_nullifier: hex_u256(env, f["buyer"]["quoteNullifierHex"].as_str().unwrap()),
        seller_quote_nullifier: hex_u256(env, f["seller"]["quoteNullifierHex"].as_str().unwrap()),
        proof_min_price: f["collar"]["proofMinPrice"].as_u64().unwrap(),
        proof_max_price: f["collar"]["proofMaxPrice"].as_u64().unwrap(),
        buyer_nullifier: hex_u256(env, f["buyer"]["nullifierHex"].as_str().unwrap()),
        seller_nullifier: hex_u256(env, f["seller"]["nullifierHex"].as_str().unwrap()),
        new_buyer_note: hex_u256(env, f["buyer"]["newNoteHex"].as_str().unwrap()),
        new_seller_note: hex_u256(env, f["seller"]["newNoteHex"].as_str().unwrap()),
    }
}

#[test]
fn test_full_e2e_unlinkable_settlement_withdrawal_and_cpu_budget() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h);
    let proof = load_proof(&h.env, &h.fixture);

    h.env.cost_estimate().budget().reset_default();
    let settle_receipt = h.client.settle_rfq(&proof, &pub_inputs);
    let settle_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    let settle_mem = h.env.cost_estimate().budget().memory_bytes_cost();
    std::println!(
        "[TELEMETRY v2] settle_rfq (12-input unlinkable): CPU = {} / 100,000,000 ({:.1}%), MEM = {} bytes",
        settle_cpu,
        (settle_cpu as f64 / 100_000_000.0) * 100.0,
        settle_mem
    );
    assert!(settle_cpu < 100_000_000);

    assert_eq!(settle_receipt.new_buyer_index, 2);
    assert_eq!(settle_receipt.new_seller_index, 3);
    assert_eq!(
        settle_receipt.new_bal_root,
        hex_u256(
            &h.env,
            h.fixture["roots"]["postSettleBalRootHex"].as_str().unwrap()
        )
    );
    assert!(h.client.is_nullifier_spent(&pub_inputs.buyer_nullifier));
    assert!(h.client.is_nullifier_spent(&pub_inputs.seller_nullifier));
    assert!(h
        .client
        .is_quote_nullifier_spent(&pub_inputs.buyer_quote_nullifier));
    assert!(h
        .client
        .is_quote_nullifier_spent(&pub_inputs.seller_quote_nullifier));

    // Replay attack MUST fail with QuoteNullifierSpent (#21)
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs),
        Err(Ok(VeilError::QuoteNullifierSpent))
    );

    // Post-quantum withdrawal with deterministic new_note_salt!
    let buyer_dest = Address::generate(&h.env);
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    let new_quote = h.fixture["buyer"]["newQuoteBal"].as_i64().unwrap() as i128;
    let new_base = h.fixture["buyer"]["newBaseBal"].as_i64().unwrap() as i128;
    let new_salt = hex_u256(&h.env, h.fixture["buyer"]["newSaltHex"].as_str().unwrap());

    let mut path = Vec::new(&h.env);
    for p in h.fixture["buyer"]["withdrawPathHex"].as_array().unwrap() {
        path.push_back(hex_u256(&h.env, p.as_str().unwrap()));
    }
    let mut indices = Vec::new(&h.env);
    for idx in h.fixture["buyer"]["withdrawIndices"].as_array().unwrap() {
        indices.push_back(idx.as_u64().unwrap() as u32);
    }

    let w_msg = h.env.as_contract(&h.contract_id, || {
        build_withdraw_msg(
            &h.env,
            &buyer_dest,
            buyer_id,
            new_quote,
            new_base,
            &new_salt,
        )
    });
    let w_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &w_msg, CTX_WITHDRAW);

    h.env.cost_estimate().budget().reset_default();
    let withdrawn_nullifier = h.client.withdraw_margin(
        &buyer_dest,
        &buyer_id,
        &new_quote,
        &new_base,
        &new_salt,
        &path,
        &indices,
        &w_sig,
    );
    let withdraw_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    std::println!(
        "[TELEMETRY v2] withdraw_margin: CPU = {} / 100,000,000 ({:.1}%)",
        withdraw_cpu,
        (withdraw_cpu as f64 / 100_000_000.0) * 100.0
    );
    assert!(withdraw_cpu < 100_000_000);

    assert_eq!(
        token::TokenClient::new(&h.env, &h.quote_token).balance(&buyer_dest),
        new_quote
    );
    assert_eq!(
        token::TokenClient::new(&h.env, &h.base_token).balance(&buyer_dest),
        new_base
    );
    assert!(h.client.is_nullifier_spent(&withdrawn_nullifier));
    assert_eq!(
        h.client.try_withdraw_margin(
            &buyer_dest,
            &buyer_id,
            &new_quote,
            &new_base,
            &new_salt,
            &path,
            &indices,
            &w_sig,
        ),
        Err(Ok(VeilError::NullifierAlreadySpent))
    );
}

#[test]
fn test_post_quantum_cancel_quote_blocks_settlement() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h);
    let proof = load_proof(&h.env, &h.fixture);
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();

    // Desk Alpha cancels its quote using ML-DSA-65 ("VEIL30:CANCEL:V1")
    let c_msg = h.env.as_contract(&h.contract_id, || {
        build_cancel_quote_msg(&h.env, buyer_id, &pub_inputs.buyer_quote_nullifier)
    });
    let c_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &c_msg, CTX_CANCEL);
    h.client
        .cancel_quote(&buyer_id, &pub_inputs.buyer_quote_nullifier, &c_sig);

    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs),
        Err(Ok(VeilError::QuoteNullifierSpent))
    );
}

#[test]
fn test_attack_oracle_collar_and_package_timestamp_staleness() {
    let h = setup_harness();
    let mut pub_inputs = prepare_committed_epoch(&h);
    let proof = load_proof(&h.env, &h.fixture);

    // Stale package_timestamp (even if write_timestamp is fresh!) -> OraclePriceStale
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &((1_797_304_000u64 - 4000) * 1000),
        &(1_797_304_000u64 * 1000),
    );
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs),
        Err(Ok(VeilError::OraclePriceStale))
    );

    // Restore fresh price, tamper proof_max_price +10% -> OracleCollarViolation
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &(1_797_303_990u64 * 1000),
        &(1_797_304_000u64 * 1000),
    );
    pub_inputs.proof_max_price = 95_000_000;
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs),
        Err(Ok(VeilError::OracleCollarViolation))
    );
}

#[test]
fn test_attack_tampered_groth16_proof_rejected() {
    let h = setup_harness();
    let mut pub_inputs = prepare_committed_epoch(&h);
    let proof = load_proof(&h.env, &h.fixture);

    pub_inputs.new_buyer_note = U256::from_u32(&h.env, 123456789);
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs),
        Err(Ok(VeilError::InvalidGroth16Proof))
    );
}

#[test]
#[should_panic]
fn test_attack_forged_ml_dsa_65_quote_panics() {
    let h = setup_harness();
    let f = &h.fixture;
    let buyer_id = f["buyer"]["deskId"].as_u64().unwrap();
    let epoch_id = f["epochId"].as_u64().unwrap();

    h.client
        .register_desk(&buyer_id, &encode_vk_bytes(&h.env, &h.buyer_sk));
    h.client.open_epoch(&epoch_id, &(1_797_304_000 + 600));

    let b_body = hex_u256(&h.env, f["buyer"]["quoteBodyCommHex"].as_str().unwrap());
    let b_msg = h.env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(&h.env, epoch_id, buyer_id, &b_body)
    });
    let mut bad_sig_arr = sign_ml_dsa(&h.env, &h.buyer_sk, &b_msg, CTX_QUOTE).to_array();
    bad_sig_arr[42] ^= 0x01;
    let bad_sig = BytesN::from_array(&h.env, &bad_sig_arr);
    h.client
        .commit_quote(&epoch_id, &buyer_id, &b_body, &bad_sig);
}

#[test]
fn test_attack_dust_deposit_dos_and_invalid_muxed_rejected() {
    let h = setup_harness();
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    h.client
        .register_desk(&buyer_id, &encode_vk_bytes(&h.env, &h.buyer_sk));

    let valid_muxed = MuxedAddress::new(h.contract_id.clone(), buyer_id);
    let salt = U256::from_u32(&h.env, 777);

    // 1-stroop Balance Tree DoS attempt MUST fail with DepositBelowMinimum (#32)!
    assert_eq!(
        h.client
            .try_deposit_margin(&h.buyer_addr, &valid_muxed, &false, &1, &salt),
        Err(Ok(VeilError::DepositBelowMinimum))
    );

    // Missing muxed ID -> MissingMuxedId (#10)
    let plain: MuxedAddress = h.contract_id.clone().into();
    assert_eq!(
        h.client
            .try_deposit_margin(&h.buyer_addr, &plain, &false, &MIN_DEPOSIT, &salt),
        Err(Ok(VeilError::MissingMuxedId))
    );

    // Valid deposit, then duplicate salt rejected -> NoteSaltAlreadyUsed (#15)
    h.client
        .deposit_margin(&h.buyer_addr, &valid_muxed, &false, &MIN_DEPOSIT, &salt);
    assert_eq!(
        h.client
            .try_deposit_margin(&h.buyer_addr, &valid_muxed, &false, &MIN_DEPOSIT, &salt),
        Err(Ok(VeilError::NoteSaltAlreadyUsed))
    );
}
