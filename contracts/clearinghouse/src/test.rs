extern crate std;

use crate::oracle::RedStonePriceData;
use crate::poseidon::PoseidonEngine;
use crate::{
    build_cancel_quote_msg, build_commit_quote_msg, build_withdraw_msg, DeskOnboardingItem,
    Groth16Proof, Groth16Vk, OraclePriceMode, SettlementPublicInputs, Veil30Clearinghouse,
    Veil30ClearinghouseClient, VeilError, CTX_CANCEL, CTX_QUOTE, CTX_WITHDRAW,
    MAX_QUOTES_PER_DESK_PER_EPOCH,
};
use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};
use serde_json::Value;
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Bn254G2Affine};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke, MuxedAddress as _},
    token, Address, Bytes, BytesN, Env, IntoVal, MuxedAddress, String, Vec, U256,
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

/// Malicious fee-on-transfer token that skims 1% on transfer (vault receives 99%).
#[contract]
pub struct FeeOnTransferToken;

#[contractimpl]
impl FeeOnTransferToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let prev: i128 = env.storage().persistent().get(&to).unwrap_or(0);
        env.storage().persistent().set(&to, &(prev + amount));
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage().persistent().get(&id).unwrap_or(0)
    }

    pub fn transfer(env: Env, from: Address, to: MuxedAddress, amount: i128) {
        from.require_auth();
        let from_bal: i128 = env.storage().persistent().get(&from).unwrap_or(0);
        assert!(from_bal >= amount, "insufficient balance");
        env.storage().persistent().set(&from, &(from_bal - amount));
        let received = amount - (amount / 100); // 1% skim fee!
        let to_addr = to.address();
        let to_bal: i128 = env.storage().persistent().get(&to_addr).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&to_addr, &(to_bal + received));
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

fn ml_dsa_key_from_byte(b: u8) -> SigningKey<MlDsa65> {
    let seed: Seed = [b; 32].into();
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

fn prepare_committed_epoch(h: &TestHarness, measure_cpu: bool) -> SettlementPublicInputs {
    let env = &h.env;
    let f = &h.fixture;
    let buyer_id = f["buyer"]["deskId"].as_u64().unwrap();
    let seller_id = f["seller"]["deskId"].as_u64().unwrap();
    let epoch_id = f["epochId"].as_u64().unwrap();

    // 1. Atomic batch onboarding (2 desks + Epoch #1 in ONE Soroban tx)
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

    // 2. CAP-84 W... deposits passing ONLY hiding salt_comm (NEVER note_secret!)
    let buyer_muxed = MuxedAddress::new(h.contract_id.clone(), buyer_id);
    let seller_muxed = MuxedAddress::new(h.contract_id.clone(), seller_id);
    let buyer_salt_comm = hex_u256(env, f["buyer"]["oldSaltCommHex"].as_str().unwrap());
    let seller_salt_comm = hex_u256(env, f["seller"]["oldSaltCommHex"].as_str().unwrap());

    if measure_cpu {
        env.cost_estimate().budget().reset_default();
    }
    let d1 = h.client.deposit_margin(
        &h.buyer_addr,
        &buyer_muxed,
        &false,
        &(f["buyer"]["depositQuote"].as_i64().unwrap() as i128),
        &buyer_salt_comm,
    );
    if measure_cpu {
        let dep_cpu = env.cost_estimate().budget().cpu_instruction_cost();
        std::println!(
            "[TELEMETRY v3] deposit_margin (Depth-10 BalTree): CPU = {} / 100,000,000 ({:.1}%)",
            dep_cpu,
            (dep_cpu as f64 / 100_000_000.0) * 100.0
        );
        assert!(dep_cpu < 100_000_000);
        env.cost_estimate().budget().reset_unlimited();
    }

    let d2 = h.client.deposit_margin(
        &h.seller_addr,
        &seller_muxed,
        &true,
        &(f["seller"]["depositBase"].as_i64().unwrap() as i128),
        &seller_salt_comm,
    );
    assert_eq!(d1.leaf_index, 0);
    assert_eq!(d2.leaf_index, 1);
    assert_eq!(
        d1.note_commitment,
        hex_u256(env, f["buyer"]["oldNoteCommHex"].as_str().unwrap())
    );
    assert_eq!(
        d2.new_bal_root,
        hex_u256(env, f["roots"]["oldBalRootHex"].as_str().unwrap())
    );

    // 3. CAP-87 ML-DSA-65 ownership- & epoch-bound quote commits into Per-Epoch Depth-6 Quote Tree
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

    if measure_cpu {
        env.cost_estimate().budget().reset_default();
    }
    let q1 = h.client.commit_quote(&epoch_id, &buyer_id, &b_body, &b_sig);
    if measure_cpu {
        let cq_cpu = env.cost_estimate().budget().cpu_instruction_cost();
        std::println!(
            "[TELEMETRY v3] commit_quote (ML-DSA-65 + Depth-6 Epoch Tree): CPU = {} / 100,000,000 ({:.1}%)",
            cq_cpu,
            (cq_cpu as f64 / 100_000_000.0) * 100.0
        );
        assert!(cq_cpu < 100_000_000);
        env.cost_estimate().budget().reset_unlimited();
    }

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
fn test_full_e2e_v3_unlinkable_settlement_muxed_withdrawal_memos_and_cpu_telemetry() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, true);
    let proof = load_proof(&h.env, &h.fixture);

    // EXPLICIT UNLINKABILITY CHECK:
    // An on-chain observer sees ONLY (desk_id, amount, salt_comm, note_comm) in deposit_margin.
    // Computing H2(H2(desk_id, salt_comm), note_comm) MUST NOT equal buyer_nullifier or seller_nullifier!
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    let seller_id = h.fixture["seller"]["deskId"].as_u64().unwrap();
    let b_salt_comm = hex_u256(
        &h.env,
        h.fixture["buyer"]["oldSaltCommHex"].as_str().unwrap(),
    );
    let b_note_comm = hex_u256(
        &h.env,
        h.fixture["buyer"]["oldNoteCommHex"].as_str().unwrap(),
    );
    let s_salt_comm = hex_u256(
        &h.env,
        h.fixture["seller"]["oldSaltCommHex"].as_str().unwrap(),
    );
    let s_note_comm = hex_u256(
        &h.env,
        h.fixture["seller"]["oldNoteCommHex"].as_str().unwrap(),
    );
    let poseidon = PoseidonEngine::new(&h.env);
    let observer_guess_buyer = poseidon
        .note_nullifier(buyer_id, &b_salt_comm, &b_note_comm)
        .unwrap();
    let observer_guess_seller = poseidon
        .note_nullifier(seller_id, &s_salt_comm, &s_note_comm)
        .unwrap();
    assert_ne!(observer_guess_buyer, pub_inputs.buyer_nullifier);
    assert_ne!(observer_guess_seller, pub_inputs.seller_nullifier);
    assert!(!h.client.is_nullifier_spent(&pub_inputs.buyer_nullifier));
    assert!(!h.client.is_nullifier_spent(&pub_inputs.seller_nullifier));

    // Encrypted settlement memos (96 bytes each <= 128B cap)
    let buyer_memo = Bytes::from_slice(&h.env, &[0xABu8; 96]);
    let seller_memo = Bytes::from_slice(&h.env, &[0xCDu8; 96]);

    h.env.cost_estimate().budget().reset_default();
    let settle_receipt = h
        .client
        .settle_rfq(&proof, &pub_inputs, &buyer_memo, &seller_memo);
    let settle_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    let settle_mem = h.env.cost_estimate().budget().memory_bytes_cost();
    std::println!(
        "[TELEMETRY v3] settle_rfq (12-input Groth16 + 2x Depth-10 BalTree + Memos): CPU = {} / 100,000,000 ({:.1}%), MEM = {} bytes",
        settle_cpu,
        (settle_cpu as f64 / 100_000_000.0) * 100.0,
        settle_mem
    );
    assert!(settle_cpu < 100_000_000);
    h.env.cost_estimate().budget().reset_unlimited();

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
        h.client
            .try_settle_rfq(&proof, &pub_inputs, &buyer_memo, &seller_memo),
        Err(Ok(VeilError::QuoteNullifierSpent))
    );

    // Two-way CAP-84 MuxedAddress post-quantum withdrawal with deterministic (new_note_secret, nonce=1)!
    let buyer_dest_base = Address::generate(&h.env);
    let buyer_dest_muxed = MuxedAddress::new(buyer_dest_base.clone(), 7777u64);
    let new_quote = h.fixture["buyer"]["newQuoteBal"].as_i64().unwrap() as i128;
    let new_base = h.fixture["buyer"]["newBaseBal"].as_i64().unwrap() as i128;
    let new_secret = hex_u256(
        &h.env,
        h.fixture["buyer"]["newNoteSecretHex"].as_str().unwrap(),
    );
    let new_nonce = hex_u256(
        &h.env,
        h.fixture["buyer"]["newNoteNonceHex"].as_str().unwrap(),
    );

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
            &buyer_dest_muxed,
            buyer_id,
            new_quote,
            new_base,
            &new_secret,
            &new_nonce,
        )
    });
    let w_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &w_msg, CTX_WITHDRAW);

    h.env.cost_estimate().budget().reset_default();
    let withdrawn_nullifier = h.client.withdraw_margin(
        &buyer_dest_muxed,
        &buyer_id,
        &new_quote,
        &new_base,
        &new_secret,
        &new_nonce,
        &path,
        &indices,
        &w_sig,
    );
    let withdraw_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    std::println!(
        "[TELEMETRY v3] withdraw_margin (ML-DSA-65 + Depth-10 Merkle + Muxed Transfer): CPU = {} / 100,000,000 ({:.1}%)",
        withdraw_cpu,
        (withdraw_cpu as f64 / 100_000_000.0) * 100.0
    );
    assert!(withdraw_cpu < 100_000_000);
    h.env.cost_estimate().budget().reset_unlimited();

    assert_eq!(
        token::TokenClient::new(&h.env, &h.quote_token).balance(&buyer_dest_base),
        new_quote
    );
    assert_eq!(
        token::TokenClient::new(&h.env, &h.base_token).balance(&buyer_dest_base),
        new_base
    );
    assert!(h.client.is_nullifier_spent(&withdrawn_nullifier));

    // Double-withdraw MUST fail with NullifierAlreadySpent
    assert_eq!(
        h.client.try_withdraw_margin(
            &buyer_dest_muxed,
            &buyer_id,
            &new_quote,
            &new_base,
            &new_secret,
            &new_nonce,
            &path,
            &indices,
            &w_sig,
        ),
        Err(Ok(VeilError::NullifierAlreadySpent))
    );
}

#[test]
fn test_legitimate_owner_cancel_quote_and_cpu_budget() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let epoch_id = h.fixture["epochId"].as_u64().unwrap();
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    let b_body = hex_u256(
        &h.env,
        h.fixture["buyer"]["quoteBodyCommHex"].as_str().unwrap(),
    );
    let b_csec = hex_u256(
        &h.env,
        h.fixture["buyer"]["cancelSecretHex"].as_str().unwrap(),
    );

    let c_msg = h.env.as_contract(&h.contract_id, || {
        build_cancel_quote_msg(&h.env, epoch_id, buyer_id, &b_body, &b_csec)
    });
    let c_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &c_msg, CTX_CANCEL);

    h.env.cost_estimate().budget().reset_default();
    let returned_null = h
        .client
        .cancel_quote(&epoch_id, &buyer_id, &b_body, &b_csec, &c_sig);
    let cancel_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    std::println!(
        "[TELEMETRY v3] cancel_quote (ML-DSA-65 + Ownership Check + Poseidon): CPU = {} / 100,000,000 ({:.1}%)",
        cancel_cpu,
        (cancel_cpu as f64 / 100_000_000.0) * 100.0
    );
    assert!(cancel_cpu < 100_000_000);
    assert_eq!(returned_null, pub_inputs.buyer_quote_nullifier);

    let empty = Bytes::new(&h.env);
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::QuoteNullifierSpent))
    );
}

#[test]
fn test_attack_cross_desk_cancel_quote_dos_rejected() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let epoch_id = h.fixture["epochId"].as_u64().unwrap();
    let seller_id = h.fixture["seller"]["deskId"].as_u64().unwrap();
    let buyer_body = hex_u256(
        &h.env,
        h.fixture["buyer"]["quoteBodyCommHex"].as_str().unwrap(),
    );
    let buyer_csec = hex_u256(
        &h.env,
        h.fixture["buyer"]["cancelSecretHex"].as_str().unwrap(),
    );

    // Malicious Seller attempts to cancel Buyer's quote using Seller's desk_id + ML-DSA key!
    let evil_msg = h.env.as_contract(&h.contract_id, || {
        build_cancel_quote_msg(&h.env, epoch_id, seller_id, &buyer_body, &buyer_csec)
    });
    let evil_sig = sign_ml_dsa(&h.env, &h.seller_sk, &evil_msg, CTX_CANCEL);

    assert_eq!(
        h.client
            .try_cancel_quote(&epoch_id, &seller_id, &buyer_body, &buyer_csec, &evil_sig),
        Err(Ok(VeilError::QuoteNotFound))
    );

    // Buyer's quote nullifier remains unspent and legitimate settlement STILL succeeds!
    assert!(!h
        .client
        .is_quote_nullifier_spent(&pub_inputs.buyer_quote_nullifier));
    let empty = Bytes::new(&h.env);
    let receipt = h.client.settle_rfq(&proof, &pub_inputs, &empty, &empty);
    assert_eq!(receipt.epoch_id, epoch_id);
}

#[test]
fn test_revoke_desk_immediately_blocks_precommitted_settlement_and_cpu_budget() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    let epoch_id = h.fixture["epochId"].as_u64().unwrap();

    assert!(h.client.is_known_asp_root(&pub_inputs.asp_root));

    h.env.cost_estimate().budget().reset_default();
    let post_revoke_root = h.client.revoke_desk(&buyer_id);
    let revoke_cpu = h.env.cost_estimate().budget().cpu_instruction_cost();
    std::println!(
        "[TELEMETRY v3] revoke_desk (Depth-10 Sparse Update + History Clear): CPU = {} / 100,000,000 ({:.1}%)",
        revoke_cpu,
        (revoke_cpu as f64 / 100_000_000.0) * 100.0
    );
    assert!(revoke_cpu < 100_000_000);
    h.env.cost_estimate().budget().reset_unlimited();

    // Matches JS Depth-10 PoseidonMerkleTree post-revocation root bit-for-bit!
    assert_eq!(
        post_revoke_root,
        hex_u256(
            &h.env,
            h.fixture["roots"]["revokedBuyerAspRootHex"]
                .as_str()
                .unwrap()
        )
    );
    assert!(h.client.is_desk_revoked(&buyer_id));
    assert!(!h.client.is_known_asp_root(&pub_inputs.asp_root));
    assert!(h.client.is_known_asp_root(&post_revoke_root));

    // Pre-committed quote settlement against old ASP root MUST immediately fail!
    let empty = Bytes::new(&h.env);
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::AspRootMismatch))
    );

    // Revoked desk cannot deposit, commit new quotes, cancel quotes, or be revoked twice
    let buyer_muxed = MuxedAddress::new(h.contract_id.clone(), buyer_id);
    assert_eq!(
        h.client.try_deposit_margin(
            &h.buyer_addr,
            &buyer_muxed,
            &false,
            &MIN_DEPOSIT,
            &U256::from_u32(&h.env, 999)
        ),
        Err(Ok(VeilError::DeskRevoked))
    );
    let new_body = U256::from_u32(&h.env, 123456);
    let q_msg = h.env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(&h.env, epoch_id, buyer_id, &new_body)
    });
    let q_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &q_msg, CTX_QUOTE);
    assert_eq!(
        h.client
            .try_commit_quote(&epoch_id, &buyer_id, &new_body, &q_sig),
        Err(Ok(VeilError::DeskRevoked))
    );
    assert_eq!(
        h.client.try_revoke_desk(&buyer_id),
        Err(Ok(VeilError::DeskRevoked))
    );
}

#[test]
fn test_asp_root_history_allows_concurrent_settlement_during_onboarding() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);

    // Onboard a 3rd institutional desk while settlement proof for 2-desk asp_root is in flight
    let desk3_sk = ml_dsa_key_from_byte(0x33);
    let r3 = h
        .client
        .register_desk(&3003u64, &encode_vk_bytes(&h.env, &desk3_sk));
    assert_ne!(r3.new_asp_root, pub_inputs.asp_root);
    assert!(h.client.is_known_asp_root(&pub_inputs.asp_root));
    assert!(h.client.is_known_asp_root(&r3.new_asp_root));

    // Concurrent in-flight settlement MUST still succeed!
    let empty = Bytes::new(&h.env);
    let receipt = h.client.settle_rfq(&proof, &pub_inputs, &empty, &empty);
    assert_eq!(receipt.new_buyer_index, 2);
}

#[test]
fn test_duplicate_ml_dsa_pk_registration_rejected() {
    let h = setup_harness();
    let pk = encode_vk_bytes(&h.env, &h.buyer_sk);
    h.client.register_desk(&1001u64, &pk);

    // Same ML-DSA public key under a different desk_id MUST fail!
    assert_eq!(
        h.client.try_register_desk(&9999u64, &pk),
        Err(Ok(VeilError::DuplicatePublicKey))
    );
}

#[test]
fn test_open_epoch_immutable_overwrite_rejected() {
    let h = setup_harness();
    let now = h.env.ledger().timestamp();
    h.client.open_epoch(&1u64, &(now + 600));

    // Admin CANNOT extend, resurrect, or shorten an already-opened epoch!
    assert_eq!(
        h.client.try_open_epoch(&1u64, &(now + 1200)),
        Err(Ok(VeilError::EpochAlreadyExists))
    );
    assert_eq!(
        h.client.try_open_epoch(&1u64, &(now + 10)),
        Err(Ok(VeilError::EpochAlreadyExists))
    );

    // bootstrap_session on an existing epoch MUST also fail with EpochAlreadyExists!
    let empty_desks = Vec::new(&h.env);
    assert_eq!(
        h.client
            .try_bootstrap_session(&empty_desks, &1u64, &(now + 900)),
        Err(Ok(VeilError::EpochAlreadyExists))
    );
}

#[test]
fn test_per_epoch_quote_tree_isolation_and_per_desk_cap() {
    let h = setup_harness();
    let now = h.env.ledger().timestamp();
    let buyer_id = 1001u64;
    h.client
        .register_desk(&buyer_id, &encode_vk_bytes(&h.env, &h.buyer_sk));
    h.client.open_epoch(&1u64, &(now + 600));
    h.client.open_epoch(&2u64, &(now + 600));

    // Commit MAX_QUOTES_PER_DESK_PER_EPOCH (=8) distinct quotes in epoch 1
    let mut last_e1_root = U256::from_u32(&h.env, 0);
    for i in 1..=MAX_QUOTES_PER_DESK_PER_EPOCH {
        let body = U256::from_u32(&h.env, 1000 + i);
        let msg = h.env.as_contract(&h.contract_id, || {
            build_commit_quote_msg(&h.env, 1u64, buyer_id, &body)
        });
        let sig = sign_ml_dsa(&h.env, &h.buyer_sk, &msg, CTX_QUOTE);
        let r = h.client.commit_quote(&1u64, &buyer_id, &body, &sig);
        assert_eq!(r.quote_index, i - 1);
        last_e1_root = r.new_quote_root;
    }

    // 9th quote in epoch 1 MUST fail with DeskEpochQuoteCapExceeded
    let body9 = U256::from_u32(&h.env, 9999);
    let msg9 = h.env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(&h.env, 1u64, buyer_id, &body9)
    });
    let sig9 = sign_ml_dsa(&h.env, &h.buyer_sk, &msg9, CTX_QUOTE);
    assert_eq!(
        h.client.try_commit_quote(&1u64, &buyer_id, &body9, &sig9),
        Err(Ok(VeilError::DeskEpochQuoteCapExceeded))
    );

    // Epoch 2 has a completely independent Quote Tree & cap!
    let msg_e2 = h.env.as_contract(&h.contract_id, || {
        build_commit_quote_msg(&h.env, 2u64, buyer_id, &body9)
    });
    let sig_e2 = sign_ml_dsa(&h.env, &h.buyer_sk, &msg_e2, CTX_QUOTE);
    let r_e2 = h.client.commit_quote(&2u64, &buyer_id, &body9, &sig_e2);
    assert_eq!(r_e2.quote_index, 0);

    // Cross-epoch quote root isolation check
    assert!(h.client.is_known_epoch_quote_root(&1u64, &last_e1_root));
    assert!(!h.client.is_known_epoch_quote_root(&2u64, &last_e1_root));
    assert!(h
        .client
        .is_known_epoch_quote_root(&2u64, &r_e2.new_quote_root));
    assert!(!h
        .client
        .is_known_epoch_quote_root(&1u64, &r_e2.new_quote_root));
}

#[test]
fn test_attack_future_oracle_timestamp_skew_staleness_and_collar() {
    let h = setup_harness();
    let mut pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let empty = Bytes::new(&h.env);
    let now = h.env.ledger().timestamp();

    // 1. Future package_timestamp (> +300s skew) -> InvalidOracleTimestamp
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &((now + 301) * 1000),
        &(now * 1000),
    );
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::InvalidOracleTimestamp))
    );

    // 2. Future write_timestamp (> +300s skew) -> InvalidOracleTimestamp
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &(now * 1000),
        &((now + 600) * 1000),
    );
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::InvalidOracleTimestamp))
    );

    // 3. Stale past package_timestamp (even if write_timestamp is fresh!) -> OraclePriceStale
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &((now - 4000) * 1000),
        &(now * 1000),
    );
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::OraclePriceStale))
    );

    // 4. Restore fresh price, tamper proof_max_price outside collar -> OracleCollarViolation
    MockRedStoneOracleClient::new(&h.env, &h.oracle_id).set_price(
        &U256::from_u128(&h.env, 11_834_319),
        &((now - 10) * 1000),
        &(now * 1000),
    );
    pub_inputs.proof_max_price = 95_000_000;
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
        Err(Ok(VeilError::OracleCollarViolation))
    );
}

#[test]
#[should_panic]
fn test_constructor_rejects_excessive_spread() {
    let env = Env::default();
    env.mock_all_auths();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let valid_vk = load_vk(&env, &fixture);
    env.register(
        Veil30Clearinghouse,
        (
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            1_001u32, // > MAX_SPREAD_BPS (1_000)
            3600u64,
            MIN_DEPOSIT,
            valid_vk,
        ),
    );
}

#[test]
#[should_panic]
fn test_constructor_rejects_excessive_oracle_age() {
    let env = Env::default();
    env.mock_all_auths();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let valid_vk = load_vk(&env, &fixture);
    env.register(
        Veil30Clearinghouse,
        (
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            86_401u64, // > MAX_ORACLE_AGE_SEC (86_400)
            MIN_DEPOSIT,
            valid_vk,
        ),
    );
}

#[test]
#[should_panic]
fn test_constructor_rejects_zero_vk_g1_alpha() {
    let env = Env::default();
    env.mock_all_auths();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let mut bad_vk = load_vk(&env, &fixture);
    bad_vk.alpha = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &[0u8; 64]));
    env.register(
        Veil30Clearinghouse,
        (
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            3600u64,
            MIN_DEPOSIT,
            bad_vk,
        ),
    );
}

#[test]
#[should_panic]
fn test_constructor_rejects_zero_vk_g2_beta() {
    let env = Env::default();
    env.mock_all_auths();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let mut bad_vk = load_vk(&env, &fixture);
    bad_vk.beta = Bn254G2Affine::from_bytes(BytesN::from_array(&env, &[0u8; 128]));
    env.register(
        Veil30Clearinghouse,
        (
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            3600u64,
            MIN_DEPOSIT,
            bad_vk,
        ),
    );
}

#[test]
fn test_attack_oversized_settlement_memos_rejected() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);

    let ok_memo = Bytes::from_slice(&h.env, &[0x11u8; 128]);
    let big_memo = Bytes::from_slice(&h.env, &[0x22u8; 129]);

    assert_eq!(
        h.client
            .try_settle_rfq(&proof, &pub_inputs, &big_memo, &ok_memo),
        Err(Ok(VeilError::InvalidMemo))
    );
    assert_eq!(
        h.client
            .try_settle_rfq(&proof, &pub_inputs, &ok_memo, &big_memo),
        Err(Ok(VeilError::InvalidMemo))
    );
}

#[test]
fn test_attack_fee_on_transfer_token_rejected_in_deposit() {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();

    let admin = Address::generate(&env);
    let buyer = Address::generate(&env);
    let fee_token_id = env.register(FeeOnTransferToken, ());
    let base_sac = env.register_stellar_asset_contract_v2(admin.clone());
    let oracle_id = env.register(MockRedStoneOracle, ());
    FeeOnTransferTokenClient::new(&env, &fee_token_id).mint(&buyer, &1_000_000_000);

    let vk = load_vk(&env, &fixture);
    let contract_id = env.register(
        Veil30Clearinghouse,
        (
            admin,
            fee_token_id,
            base_sac.address(),
            oracle_id,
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
    client.register_desk(&1001u64, &encode_vk_bytes(&env, &buyer_sk));

    let muxed = MuxedAddress::new(contract_id, 1001u64);
    assert_eq!(
        client.try_deposit_margin(
            &buyer,
            &muxed,
            &false,
            &100_000_000,
            &U256::from_u32(&env, 777),
        ),
        Err(Ok(VeilError::UnexpectedTransferAmount))
    );
    // Balance tree state MUST remain rolled back (bal_next_index == 0)!
    assert_eq!(client.get_state().bal_next_index, 0);
}

#[test]
fn test_attack_tampered_groth16_proof_rejected() {
    let h = setup_harness();
    let mut pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let empty = Bytes::new(&h.env);

    pub_inputs.new_buyer_note = U256::from_u32(&h.env, 123456789);
    assert_eq!(
        h.client.try_settle_rfq(&proof, &pub_inputs, &empty, &empty),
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
#[should_panic]
fn test_attack_tampered_withdraw_muxed_id_panics() {
    let h = setup_harness();
    let pub_inputs = prepare_committed_epoch(&h, false);
    let proof = load_proof(&h.env, &h.fixture);
    let empty = Bytes::new(&h.env);
    h.client.settle_rfq(&proof, &pub_inputs, &empty, &empty);

    let buyer_dest = Address::generate(&h.env);
    let signed_muxed = MuxedAddress::new(buyer_dest.clone(), 7777u64);
    let tampered_muxed = MuxedAddress::new(buyer_dest, 8888u64);

    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    let new_quote = h.fixture["buyer"]["newQuoteBal"].as_i64().unwrap() as i128;
    let new_base = h.fixture["buyer"]["newBaseBal"].as_i64().unwrap() as i128;
    let new_secret = hex_u256(
        &h.env,
        h.fixture["buyer"]["newNoteSecretHex"].as_str().unwrap(),
    );
    let new_nonce = hex_u256(
        &h.env,
        h.fixture["buyer"]["newNoteNonceHex"].as_str().unwrap(),
    );
    let mut path = Vec::new(&h.env);
    for p in h.fixture["buyer"]["withdrawPathHex"].as_array().unwrap() {
        path.push_back(hex_u256(&h.env, p.as_str().unwrap()));
    }
    let mut indices = Vec::new(&h.env);
    for idx in h.fixture["buyer"]["withdrawIndices"].as_array().unwrap() {
        indices.push_back(idx.as_u64().unwrap() as u32);
    }

    // Sign for muxed ID 7777, submit with muxed ID 8888 -> ML-DSA-65 MUST reject!
    let w_msg = h.env.as_contract(&h.contract_id, || {
        build_withdraw_msg(
            &h.env,
            &signed_muxed,
            buyer_id,
            new_quote,
            new_base,
            &new_secret,
            &new_nonce,
        )
    });
    let w_sig = sign_ml_dsa(&h.env, &h.buyer_sk, &w_msg, CTX_WITHDRAW);
    h.client.withdraw_margin(
        &tampered_muxed,
        &buyer_id,
        &new_quote,
        &new_base,
        &new_secret,
        &new_nonce,
        &path,
        &indices,
        &w_sig,
    );
}

#[test]
#[should_panic]
fn test_non_mocked_admin_require_auth_rejected() {
    let env = Env::default();
    // Deliberately NO env.mock_all_auths()!
    env.cost_estimate().budget().reset_unlimited();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();

    let admin = Address::generate(&env);
    let q_tok = Address::generate(&env);
    let b_tok = Address::generate(&env);
    let oracle = Address::generate(&env);
    let vk = load_vk(&env, &fixture);

    let contract_id = env.register(
        Veil30Clearinghouse,
        (
            admin,
            q_tok,
            b_tok,
            oracle,
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            3600u64,
            MIN_DEPOSIT,
            vk,
        ),
    );
    let client = Veil30ClearinghouseClient::new(&env, &contract_id);
    let sk = ml_dsa_key_from_byte(0x55);
    // Calling register_desk without admin auth MUST panic with HostError(Auth)!
    client.register_desk(&1001u64, &encode_vk_bytes(&env, &sk));
}

#[test]
#[should_panic]
fn test_non_mocked_deposit_require_auth_rejected() {
    let env = Env::default();
    // Deliberately NO env.mock_all_auths()!
    env.cost_estimate().budget().reset_unlimited();
    let fixture: Value = serde_json::from_str(GOLDEN_JSON).unwrap();

    let admin = Address::generate(&env);
    let buyer = Address::generate(&env);
    let quote_sac = env.register_stellar_asset_contract_v2(admin.clone());
    let base_sac = env.register_stellar_asset_contract_v2(admin.clone());
    let oracle = Address::generate(&env);
    let vk = load_vk(&env, &fixture);

    let contract_id = env.register(
        Veil30Clearinghouse,
        (
            admin.clone(),
            quote_sac.address(),
            base_sac.address(),
            oracle,
            String::from_str(&env, "XLM"),
            OraclePriceMode::InverseUsd,
            500u32,
            3600u64,
            MIN_DEPOSIT,
            vk,
        ),
    );
    let client = Veil30ClearinghouseClient::new(&env, &contract_id);
    let sk = ml_dsa_key_from_byte(0x66);
    let pk = encode_vk_bytes(&env, &sk);

    // Authorize ONLY admin's register_desk invocation explicitly
    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "register_desk",
            args: (1001u64, pk.clone()).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.register_desk(&1001u64, &pk);

    // Now attempt deposit_margin WITHOUT buyer authorization -> MUST panic!
    let muxed = MuxedAddress::new(contract_id, 1001u64);
    client.deposit_margin(
        &buyer,
        &muxed,
        &false,
        &MIN_DEPOSIT,
        &U256::from_u32(&env, 42),
    );
}

#[test]
fn test_dust_deposit_invalid_muxed_duplicate_comm_and_extend_ttl() {
    let h = setup_harness();
    let buyer_id = h.fixture["buyer"]["deskId"].as_u64().unwrap();
    h.client
        .register_desk(&buyer_id, &encode_vk_bytes(&h.env, &h.buyer_sk));
    let now = h.env.ledger().timestamp();
    h.client.open_epoch(&1u64, &(now + 600));

    let valid_muxed = MuxedAddress::new(h.contract_id.clone(), buyer_id);
    let salt_comm = U256::from_u32(&h.env, 777);

    // 1-stroop Balance Tree DoS attempt -> DepositBelowMinimum (#32)
    assert_eq!(
        h.client
            .try_deposit_margin(&h.buyer_addr, &valid_muxed, &false, &1, &salt_comm),
        Err(Ok(VeilError::DepositBelowMinimum))
    );

    // Missing muxed ID -> MissingMuxedId (#10)
    let plain: MuxedAddress = h.contract_id.clone().into();
    assert_eq!(
        h.client
            .try_deposit_margin(&h.buyer_addr, &plain, &false, &MIN_DEPOSIT, &salt_comm),
        Err(Ok(VeilError::MissingMuxedId))
    );

    // Wrong contract target in MuxedAddress -> InvalidMuxedTarget (#9)
    let wrong_muxed = MuxedAddress::new(Address::generate(&h.env), buyer_id);
    assert_eq!(
        h.client.try_deposit_margin(
            &h.buyer_addr,
            &wrong_muxed,
            &false,
            &MIN_DEPOSIT,
            &salt_comm
        ),
        Err(Ok(VeilError::InvalidMuxedTarget))
    );

    // Zero salt_comm -> ZeroNoteSalt (#14)
    assert_eq!(
        h.client.try_deposit_margin(
            &h.buyer_addr,
            &valid_muxed,
            &false,
            &MIN_DEPOSIT,
            &U256::from_u32(&h.env, 0)
        ),
        Err(Ok(VeilError::ZeroNoteSalt))
    );

    // Valid deposit, then duplicate (desk_id, amount, salt_comm) -> NoteSaltAlreadyUsed (#15)
    h.client.deposit_margin(
        &h.buyer_addr,
        &valid_muxed,
        &false,
        &MIN_DEPOSIT,
        &salt_comm,
    );
    assert_eq!(
        h.client.try_deposit_margin(
            &h.buyer_addr,
            &valid_muxed,
            &false,
            &MIN_DEPOSIT,
            &salt_comm
        ),
        Err(Ok(VeilError::NoteSaltAlreadyUsed))
    );

    // Permissionless extend_ttl & state view smoke checks
    h.client.extend_ttl();
    let st = h.client.get_state();
    assert_eq!(st.asp_next_index, 1);
    assert_eq!(st.bal_next_index, 1);
    assert_eq!(st.latest_epoch_id, 1);
    let ep = h.client.get_epoch_state(&1u64).unwrap();
    assert_eq!(ep.epoch_id, 1);
    assert_eq!(ep.quote_next_index, 0);
}
