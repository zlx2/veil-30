//! # VEIL-30 Clearinghouse (`veil30-clearinghouse`)
//!
//! Institutional dark Request-For-Quote (RFQ) and tokenized treasury clearinghouse
//! engineered natively for **Stellar Protocol 30 ("Bell")**.
//!
//! ## Cryptographic Architecture
//! - **CAP-84 (`MuxedAddress` / `W...`)**: Zero-reserve multi-desk custody routing into one vault.
//!   Storage is strictly keyed by extracted `u64 desk_id`, never by `MuxedAddress`.
//! - **CAP-87 (`ml_dsa_65_verify`)**: NIST FIPS-204 post-quantum authorization (`1,952B` PK,
//!   `3,309B` sig) with domain-separated contexts (`VEIL30:QUOTE:V1`, `VEIL30:CANCEL:V1`,
//!   `VEIL30:WITHDRAW:V1`) bound to `network_id || contract_strkey`.
//! - **CAP-75 (`poseidon_permutation`)**: Unified BN254 `Poseidon(2)` engine driving three
//!   on-chain incremental Merkle trees:
//!   1. **ASP Compliance Tree** (Depth 4, 16 desks)
//!   2. **Unlinkable Quote Tree** (Depth 4, 16 quotes + 16-root history)
//!   3. **Shielded Balance Tree** (Depth 8, 256 notes + 32-root history)
//! - **P25/26 Native BN254 Groth16 (`g1_msm` + `pairing_check`)**: Verifies 12-public-input
//!   atomic settlement proofs inside a live RedStone oracle price collar with zero on-chain
//!   leakage of counterparty identities, trade direction, sizes, or prices.
//! - **CAP-88 Safety + Storage Lifecycle**: Atomic `__constructor` deployment, timestamp-safe
//!   (`<=`) epoch checks, anti-DoS `min_deposit_amount`, and explicit `extend_ttl` maintenance.

#![no_std]

mod groth16;
mod merkle;
mod oracle;
mod poseidon;
mod poseidon_t3;
mod types;

#[cfg(test)]
mod test;

use crate::groth16::verify_groth16_proof;
use crate::merkle::{
    compute_bal_root_from_path, init_trees, insert_asp_leaf, insert_bal_leaf, insert_quote_leaf,
};
use crate::oracle::fetch_live_collar;
use crate::poseidon::{ensure_in_fr, pk_hash_from_ml_dsa_pk, PoseidonEngine};
pub use crate::types::{
    ClearinghouseConfig, ClearinghouseState, DataKey, DepositReceipt, DeskInfo, DeskOnboardingItem,
    DeskRegistrationReceipt, Groth16Proof, Groth16Vk, LiveCollar, OraclePriceMode,
    QuoteCommitReceipt, SettlementPublicInputs, SettlementReceipt, VeilError, ASP_TREE_DEPTH,
    BAL_TREE_CAPACITY, BAL_TREE_DEPTH, EXPECTED_PUBLIC_INPUTS, QUOTE_TREE_DEPTH, TTL_BUMP,
    TTL_THRESHOLD,
};
use soroban_sdk::crypto::bn254::Bn254Fr;
use soroban_sdk::{
    contract, contractevent, contractimpl, token, vec, Address, Bytes, BytesN, Env, MuxedAddress,
    String, Vec, U256,
};

/// Domain-separation context for sealed quote commitments (FIPS-204 pure ML-DSA-65).
const CTX_QUOTE: &[u8] = b"VEIL30:QUOTE:V1";
/// Domain-separation context for post-quantum quote cancellations.
const CTX_CANCEL: &[u8] = b"VEIL30:CANCEL:V1";
/// Domain-separation context for post-quantum shielded balance exits.
const CTX_WITHDRAW: &[u8] = b"VEIL30:WITHDRAW:V1";

// ============================================================================
// CONTRACT EVENTS (Protocol 30 Spec-Shaking V2)
// ============================================================================

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeskRegisteredEvent {
    #[topic]
    pub desk_id: u64,
    pub asp_index: u32,
    pub pk_hash: U256,
    pub asp_root: U256,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarginDepositedEvent {
    #[topic]
    pub desk_id: u64,
    pub is_base: bool,
    pub leaf_index: u32,
    pub note_commitment: U256,
    pub bal_root: U256,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuoteCommittedEvent {
    #[topic]
    pub epoch_id: u64,
    #[topic]
    pub desk_id: u64,
    pub quote_index: u32,
    pub bound_quote_comm: U256,
    pub quote_root: U256,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuoteCancelledEvent {
    #[topic]
    pub desk_id: u64,
    pub quote_nullifier: U256,
}

/// Public settlement telemetry event.
/// Strictly omits desk IDs, quote commitments, trade direction, sizes, limit prices,
/// and execution price—publishing only opaque nullifiers, note commitments, and collar bounds.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RfqSettledEvent {
    #[topic]
    pub epoch_id: u64,
    pub quote_root: U256,
    pub buyer_quote_nullifier: U256,
    pub seller_quote_nullifier: U256,
    pub buyer_nullifier: U256,
    pub seller_nullifier: U256,
    pub new_buyer_note: U256,
    pub new_seller_note: U256,
    pub new_buyer_index: u32,
    pub new_seller_index: u32,
    pub bal_root: U256,
    pub live_min_price: u64,
    pub live_max_price: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarginWithdrawnEvent {
    #[topic]
    pub desk_id: u64,
    pub to: Address,
    pub nullifier: U256,
    pub quote_bal: i128,
    pub base_bal: i128,
}

// ============================================================================
// CANONICAL POST-QUANTUM MESSAGE BUILDERS & STORAGE HELPERS
// ============================================================================

/// Appends a Stellar strkey (`G...` / `C...`, 56 ASCII bytes) safely onto `dst`.
fn append_str_ascii(env: &Env, dst: &mut Bytes, s: &String) {
    let len = s.len() as usize;
    assert!(len <= 72, "strkey length exceeds 72 bytes");
    let mut buf = [0u8; 72];
    s.copy_into_slice(&mut buf[..len]);
    dst.append(&Bytes::from_slice(env, &buf[..len]));
}

/// Canonical payload signed by ML-DSA-65 under `CTX_QUOTE`:
/// `network_id (32B) || contract_strkey (56B) || epoch_id (8B BE) || desk_id (8B BE) || quote_body_comm (32B BE)`.
fn build_commit_quote_msg(env: &Env, epoch_id: u64, desk_id: u64, quote_body_comm: &U256) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    msg.append(&Bytes::from_slice(env, &epoch_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&quote_body_comm.to_be_bytes());
    msg
}

/// Canonical payload signed by ML-DSA-65 under `CTX_CANCEL`:
/// `network_id (32B) || contract_strkey (56B) || desk_id (8B BE) || quote_nullifier (32B BE)`.
fn build_cancel_quote_msg(env: &Env, desk_id: u64, quote_nullifier: &U256) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&quote_nullifier.to_be_bytes());
    msg
}

/// Canonical payload signed by ML-DSA-65 under `CTX_WITHDRAW`:
/// `network_id (32B) || contract_strkey (56B) || to_strkey (56B) || desk_id (8B BE) || quote_bal (16B BE) || base_bal (16B BE) || note_salt (32B BE)`.
fn build_withdraw_msg(
    env: &Env,
    to: &Address,
    desk_id: u64,
    quote_bal: i128,
    base_bal: i128,
    note_salt: &U256,
) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    append_str_ascii(env, &mut msg, &to.to_string());
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &quote_bal.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &base_bal.to_be_bytes()));
    msg.append(&note_salt.to_be_bytes());
    msg
}

/// Bumps instance storage TTL on every mutating call so configuration and VK remain live.
fn extend_instance(env: &Env) {
    env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_BUMP);
}

/// Writes a persistent ledger entry and extends its TTL in one helper.
fn set_persistent<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(
    env: &Env,
    key: &DataKey,
    val: &V,
) {
    let store = env.storage().persistent();
    store.set(key, val);
    store.extend_ttl(key, TTL_THRESHOLD, TTL_BUMP);
}

fn load_config(env: &Env) -> Result<ClearinghouseConfig, VeilError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(VeilError::NotInitialized)
}

fn load_vk(env: &Env) -> Result<Groth16Vk, VeilError> {
    env.storage()
        .instance()
        .get(&DataKey::VerificationKey)
        .ok_or(VeilError::NotInitialized)
}

/// Internal desk registration helper shared by `register_desk` and `bootstrap_session`.
/// Reuses a single `PoseidonEngine` instance when batch-onboarding multiple desks.
fn register_desk_internal(
    env: &Env,
    poseidon: &PoseidonEngine,
    desk_id: u64,
    ml_dsa_pk: BytesN<1952>,
) -> Result<DeskRegistrationReceipt, VeilError> {
    let store = env.storage().persistent();
    if store.has(&DataKey::DeskInfo(desk_id)) {
        return Err(VeilError::DeskAlreadyRegistered);
    }

    let pk_hash = pk_hash_from_ml_dsa_pk(env, &ml_dsa_pk);
    let leaf = poseidon.asp_leaf(desk_id, &pk_hash)?;
    let (asp_index, new_asp_root) = insert_asp_leaf(env, poseidon, leaf)?;

    let info = DeskInfo {
        desk_id,
        pk_hash: pk_hash.clone(),
        asp_index,
        ml_dsa_pk,
    };
    set_persistent(env, &DataKey::DeskInfo(desk_id), &info);

    DeskRegisteredEvent {
        desk_id,
        asp_index,
        pk_hash: pk_hash.clone(),
        asp_root: new_asp_root.clone(),
    }
    .publish(env);

    Ok(DeskRegistrationReceipt {
        desk_id,
        asp_index,
        pk_hash,
        new_asp_root,
    })
}

// ============================================================================
// VEIL-30 CLEARINGHOUSE CONTRACT
// ============================================================================

#[contract]
pub struct Veil30Clearinghouse;

#[contractimpl]
impl Veil30Clearinghouse {
    /// Atomic Soroban constructor executed at deployment time.
    ///
    /// Eliminates separate-tx `init()` front-running, validates Groth16 G1 verification key points
    /// on the BN254 curve, stores oracle/spread/anti-DoS config, and initializes all three
    /// CAP-75 Poseidon incremental Merkle trees.
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        env: Env,
        admin: Address,
        quote_token: Address,
        base_token: Address,
        oracle: Address,
        oracle_feed_id: String,
        oracle_mode: OraclePriceMode,
        max_spread_bps: u32,
        max_oracle_age_sec: u64,
        min_deposit_amount: i128,
        vk: Groth16Vk,
    ) -> Result<(), VeilError> {
        if max_spread_bps == 0
            || max_spread_bps >= 5_000
            || max_oracle_age_sec == 0
            || min_deposit_amount <= 0
            || quote_token == base_token
        {
            return Err(VeilError::InvalidConfig);
        }
        if vk.ic.len() != EXPECTED_PUBLIC_INPUTS + 1 {
            return Err(VeilError::InvalidVkLength);
        }

        // Verify all G1 points in the verification key lie on BN254 before accepting them.
        let bn254 = env.crypto().bn254();
        if !bn254.g1_is_on_curve(&vk.alpha) {
            return Err(VeilError::InvalidConfig);
        }
        for pt in vk.ic.iter() {
            if !bn254.g1_is_on_curve(&pt) {
                return Err(VeilError::InvalidConfig);
            }
        }

        let cfg = ClearinghouseConfig {
            admin,
            quote_token,
            base_token,
            oracle,
            oracle_feed_id,
            oracle_mode,
            max_spread_bps,
            max_oracle_age_sec,
            min_deposit_amount,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::VerificationKey, &vk);
        extend_instance(&env);

        set_persistent(&env, &DataKey::TotalSettlements, &0u64);

        let poseidon = PoseidonEngine::new(&env);
        let _ = init_trees(&env, &poseidon)?;
        Ok(())
    }

    /// Registers a single institutional desk with its NIST FIPS-204 ML-DSA-65 public key.
    /// Computes `pk_hash` on-chain and inserts `Poseidon2(desk_id, pk_hash)` into the ASP tree.
    pub fn register_desk(
        env: Env,
        desk_id: u64,
        ml_dsa_pk: BytesN<1952>,
    ) -> Result<DeskRegistrationReceipt, VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);

        let poseidon = PoseidonEngine::new(&env);
        register_desk_internal(&env, &poseidon, desk_id, ml_dsa_pk)
    }

    /// Atomically onboards a batch of institutional desks and opens an RFQ epoch in one transaction.
    /// Reuses a single `PoseidonEngine` across all ASP insertions to cut CPU cost and ledger latency.
    pub fn bootstrap_session(
        env: Env,
        desks: Vec<DeskOnboardingItem>,
        epoch_id: u64,
        deadline_ts: u64,
    ) -> Result<Vec<DeskRegistrationReceipt>, VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);

        if deadline_ts < env.ledger().timestamp() {
            return Err(VeilError::EpochExpired);
        }

        let poseidon = PoseidonEngine::new(&env);
        let mut receipts = Vec::new(&env);
        for item in desks.iter() {
            let receipt = register_desk_internal(&env, &poseidon, item.desk_id, item.ml_dsa_pk)?;
            receipts.push_back(receipt);
        }
        set_persistent(&env, &DataKey::EpochDeadline(epoch_id), &deadline_ts);
        Ok(receipts)
    }

    /// Opens (or extends) an RFQ settlement epoch with a CAP-88-safe deadline timestamp (seconds).
    pub fn open_epoch(env: Env, epoch_id: u64, deadline_ts: u64) -> Result<(), VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);
        if deadline_ts < env.ledger().timestamp() {
            return Err(VeilError::EpochExpired);
        }
        set_persistent(&env, &DataKey::EpochDeadline(epoch_id), &deadline_ts);
        Ok(())
    }

    /// Deposits quote or base collateral via a zero-reserve CAP-84 `W...` muxed contract address.
    ///
    /// Enforces:
    /// 1. `amount >= min_deposit_amount` (anti-DoS guard against Balance tree flooding)
    /// 2. `desk_muxed.address() == current_contract_address()` and valid `u64 desk_id`
    /// 3. Registered desk, non-zero canonical `note_salt`, and unused deposit nullifier
    /// 4. On-chain CAP-75 Poseidon note commitment inserted before external SAC transfer
    pub fn deposit_margin(
        env: Env,
        from: Address,
        desk_muxed: MuxedAddress,
        is_base: bool,
        amount: i128,
        note_salt: U256,
    ) -> Result<DepositReceipt, VeilError> {
        let cfg = load_config(&env)?;
        extend_instance(&env);

        if amount <= 0 {
            return Err(VeilError::InvalidAmount);
        }
        if amount < cfg.min_deposit_amount {
            return Err(VeilError::DepositBelowMinimum);
        }
        if amount > u64::MAX as i128 {
            return Err(VeilError::AmountExceeds64Bit);
        }
        if desk_muxed.address() != env.current_contract_address() {
            return Err(VeilError::InvalidMuxedTarget);
        }
        let desk_id = desk_muxed.id().ok_or(VeilError::MissingMuxedId)?;

        let store = env.storage().persistent();
        if !store.has(&DataKey::DeskInfo(desk_id)) {
            return Err(VeilError::DeskNotRegistered);
        }
        if note_salt == U256::from_u32(&env, 0) {
            return Err(VeilError::ZeroNoteSalt);
        }
        ensure_in_fr(&env, &note_salt)?;

        let (quote_bal, base_bal) = if is_base {
            (0u64, amount as u64)
        } else {
            (amount as u64, 0u64)
        };

        let poseidon = PoseidonEngine::new(&env);
        let note_comm = poseidon.note_commitment(desk_id, quote_bal, base_bal, &note_salt)?;
        let nullifier = poseidon.note_nullifier(desk_id, &note_salt, &note_comm)?;
        if store.has(&DataKey::DepositSaltUsed(nullifier.clone()))
            || store.has(&DataKey::NullifierSpent(nullifier.clone()))
        {
            return Err(VeilError::NoteSaltAlreadyUsed);
        }

        // Effects before external token transfer.
        let (leaf_index, new_bal_root) = insert_bal_leaf(&env, &poseidon, note_comm.clone())?;
        set_persistent(&env, &DataKey::DepositSaltUsed(nullifier), &true);

        from.require_auth();
        let token_addr = if is_base {
            &cfg.base_token
        } else {
            &cfg.quote_token
        };
        token::TokenClient::new(&env, token_addr).transfer(&from, &desk_muxed, &amount);

        MarginDepositedEvent {
            desk_id,
            is_base,
            leaf_index,
            note_commitment: note_comm.clone(),
            bal_root: new_bal_root.clone(),
        }
        .publish(&env);

        Ok(DepositReceipt {
            desk_id,
            leaf_index,
            note_commitment: note_comm,
            new_bal_root,
        })
    }

    /// Commits a sealed RFQ quote authenticated by CAP-87 NIST FIPS-204 ML-DSA-65.
    ///
    /// Computes `bound_quote_comm = Poseidon2(desk_id, quote_body_comm)` on-chain (preventing
    /// cross-desk impersonation) and inserts it into the Depth-4 Unlinkable Quote Tree so
    /// subsequent settlements never disclose which two desks matched.
    pub fn commit_quote(
        env: Env,
        epoch_id: u64,
        desk_id: u64,
        quote_body_comm: U256,
        ml_dsa_sig: BytesN<3309>,
    ) -> Result<QuoteCommitReceipt, VeilError> {
        let _cfg = load_config(&env)?;
        extend_instance(&env);
        ensure_in_fr(&env, &quote_body_comm)?;

        let store = env.storage().persistent();
        let deadline: u64 = store
            .get(&DataKey::EpochDeadline(epoch_id))
            .ok_or(VeilError::EpochNotOpen)?;
        if env.ledger().timestamp() > deadline {
            return Err(VeilError::EpochExpired);
        }

        let desk: DeskInfo = store
            .get(&DataKey::DeskInfo(desk_id))
            .ok_or(VeilError::DeskNotRegistered)?;

        let msg = build_commit_quote_msg(&env, epoch_id, desk_id, &quote_body_comm);
        let ctx = Bytes::from_slice(&env, CTX_QUOTE);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        let poseidon = PoseidonEngine::new(&env);
        let bound_comm = poseidon.bound_quote_comm(desk_id, &quote_body_comm)?;
        if store.has(&DataKey::QuoteCommitSeen(bound_comm.clone())) {
            return Err(VeilError::QuoteAlreadyCommitted);
        }

        let (quote_index, new_quote_root) = insert_quote_leaf(&env, &poseidon, bound_comm.clone())?;
        set_persistent(&env, &DataKey::QuoteCommitSeen(bound_comm.clone()), &true);

        QuoteCommittedEvent {
            epoch_id,
            desk_id,
            quote_index,
            bound_quote_comm: bound_comm.clone(),
            quote_root: new_quote_root.clone(),
        }
        .publish(&env);

        Ok(QuoteCommitReceipt {
            epoch_id,
            desk_id,
            quote_index,
            bound_quote_comm: bound_comm,
            new_quote_root,
        })
    }

    /// Post-quantum quote cancellation authenticated by ML-DSA-65 (`VEIL30:CANCEL:V1`).
    /// Permanently marks `quote_nullifier` spent so the quote can never be settled.
    pub fn cancel_quote(
        env: Env,
        desk_id: u64,
        quote_nullifier: U256,
        ml_dsa_sig: BytesN<3309>,
    ) -> Result<(), VeilError> {
        let _cfg = load_config(&env)?;
        extend_instance(&env);
        ensure_in_fr(&env, &quote_nullifier)?;

        let store = env.storage().persistent();
        let desk: DeskInfo = store
            .get(&DataKey::DeskInfo(desk_id))
            .ok_or(VeilError::DeskNotRegistered)?;
        if store.has(&DataKey::QuoteNullifierSpent(quote_nullifier.clone())) {
            return Err(VeilError::QuoteNullifierSpent);
        }

        let msg = build_cancel_quote_msg(&env, desk_id, &quote_nullifier);
        let ctx = Bytes::from_slice(&env, CTX_CANCEL);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        set_persistent(
            &env,
            &DataKey::QuoteNullifierSpent(quote_nullifier.clone()),
            &true,
        );
        QuoteCancelledEvent {
            desk_id,
            quote_nullifier,
        }
        .publish(&env);
        Ok(())
    }

    /// Executes an atomic unlinkable zero-knowledge RFQ settlement over 12 public inputs.
    ///
    /// Verification pipeline:
    /// 1. Canonical BN254 `Fr` range checks & capacity check (`bal_next + 2 <= 256`)
    /// 2. CAP-88 safe epoch deadline (`timestamp <= deadline`)
    /// 3. Historical `KnownBalRoot`, historical `KnownQuoteRoot`, and live `AspRoot` checks
    /// 4. Distinctness and unspent status of all 4 nullifiers (2 quote + 2 balance)
    /// 5. Live RedStone price collar containment (`live_min <= proof_min <= proof_max <= live_max`)
    /// 6. Native BN254 Groth16 `g1_msm` + `pairing_check`
    /// 7. Atomic nullifier consumption & dual CAP-75 Poseidon balance tree insertions
    pub fn settle_rfq(
        env: Env,
        proof: Groth16Proof,
        pub_inputs: SettlementPublicInputs,
    ) -> Result<SettlementReceipt, VeilError> {
        let cfg = load_config(&env)?;
        let vk = load_vk(&env)?;
        extend_instance(&env);
        let store = env.storage().persistent();

        ensure_in_fr(&env, &pub_inputs.old_bal_root)?;
        ensure_in_fr(&env, &pub_inputs.asp_root)?;
        ensure_in_fr(&env, &pub_inputs.quote_root)?;
        ensure_in_fr(&env, &pub_inputs.buyer_quote_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.seller_quote_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.buyer_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.seller_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.new_buyer_note)?;
        ensure_in_fr(&env, &pub_inputs.new_seller_note)?;

        let bal_next: u32 = store
            .get(&DataKey::BalNextIndex)
            .ok_or(VeilError::NotInitialized)?;
        if bal_next + 2 > BAL_TREE_CAPACITY {
            return Err(VeilError::BalTreeFull);
        }

        let deadline: u64 = store
            .get(&DataKey::EpochDeadline(pub_inputs.epoch_id))
            .ok_or(VeilError::EpochNotOpen)?;
        if env.ledger().timestamp() > deadline {
            return Err(VeilError::EpochExpired);
        }

        if !store
            .get(&DataKey::KnownBalRoot(pub_inputs.old_bal_root.clone()))
            .unwrap_or(false)
        {
            return Err(VeilError::UnknownBalRoot);
        }
        if !store
            .get(&DataKey::KnownQuoteRoot(pub_inputs.quote_root.clone()))
            .unwrap_or(false)
        {
            return Err(VeilError::UnknownQuoteRoot);
        }
        let cur_asp_root: U256 = store
            .get(&DataKey::AspRoot)
            .ok_or(VeilError::NotInitialized)?;
        if pub_inputs.asp_root != cur_asp_root {
            return Err(VeilError::AspRootMismatch);
        }

        if pub_inputs.buyer_quote_nullifier == pub_inputs.seller_quote_nullifier
            || pub_inputs.buyer_nullifier == pub_inputs.seller_nullifier
        {
            return Err(VeilError::IdenticalNullifiers);
        }
        if store.has(&DataKey::QuoteNullifierSpent(
            pub_inputs.buyer_quote_nullifier.clone(),
        )) || store.has(&DataKey::QuoteNullifierSpent(
            pub_inputs.seller_quote_nullifier.clone(),
        )) {
            return Err(VeilError::QuoteNullifierSpent);
        }
        if store.has(&DataKey::NullifierSpent(pub_inputs.buyer_nullifier.clone()))
            || store.has(&DataKey::NullifierSpent(
                pub_inputs.seller_nullifier.clone(),
            ))
        {
            return Err(VeilError::NullifierAlreadySpent);
        }

        let collar = fetch_live_collar(&env, &cfg)?;
        if pub_inputs.proof_min_price > pub_inputs.proof_max_price
            || pub_inputs.proof_min_price < collar.min_price
            || pub_inputs.proof_max_price > collar.max_price
        {
            return Err(VeilError::OracleCollarViolation);
        }

        let fr_inputs: Vec<Bn254Fr> = vec![
            &env,
            Bn254Fr::from_u256(pub_inputs.old_bal_root.clone()),
            Bn254Fr::from_u256(pub_inputs.asp_root.clone()),
            Bn254Fr::from_u256(pub_inputs.quote_root.clone()),
            Bn254Fr::from_u256(U256::from_u128(&env, pub_inputs.epoch_id as u128)),
            Bn254Fr::from_u256(pub_inputs.buyer_quote_nullifier.clone()),
            Bn254Fr::from_u256(pub_inputs.seller_quote_nullifier.clone()),
            Bn254Fr::from_u256(U256::from_u128(&env, pub_inputs.proof_min_price as u128)),
            Bn254Fr::from_u256(U256::from_u128(&env, pub_inputs.proof_max_price as u128)),
            Bn254Fr::from_u256(pub_inputs.buyer_nullifier.clone()),
            Bn254Fr::from_u256(pub_inputs.seller_nullifier.clone()),
            Bn254Fr::from_u256(pub_inputs.new_buyer_note.clone()),
            Bn254Fr::from_u256(pub_inputs.new_seller_note.clone()),
        ];
        verify_groth16_proof(&env, &vk, &proof, &fr_inputs)?;

        set_persistent(
            &env,
            &DataKey::QuoteNullifierSpent(pub_inputs.buyer_quote_nullifier.clone()),
            &true,
        );
        set_persistent(
            &env,
            &DataKey::QuoteNullifierSpent(pub_inputs.seller_quote_nullifier.clone()),
            &true,
        );
        set_persistent(
            &env,
            &DataKey::NullifierSpent(pub_inputs.buyer_nullifier.clone()),
            &true,
        );
        set_persistent(
            &env,
            &DataKey::NullifierSpent(pub_inputs.seller_nullifier.clone()),
            &true,
        );

        let poseidon = PoseidonEngine::new(&env);
        let (new_buyer_index, _) =
            insert_bal_leaf(&env, &poseidon, pub_inputs.new_buyer_note.clone())?;
        let (new_seller_index, new_bal_root) =
            insert_bal_leaf(&env, &poseidon, pub_inputs.new_seller_note.clone())?;

        let prev_count: u64 = store.get(&DataKey::TotalSettlements).unwrap_or(0);
        set_persistent(&env, &DataKey::TotalSettlements, &(prev_count + 1));

        RfqSettledEvent {
            epoch_id: pub_inputs.epoch_id,
            quote_root: pub_inputs.quote_root,
            buyer_quote_nullifier: pub_inputs.buyer_quote_nullifier,
            seller_quote_nullifier: pub_inputs.seller_quote_nullifier,
            buyer_nullifier: pub_inputs.buyer_nullifier,
            seller_nullifier: pub_inputs.seller_nullifier,
            new_buyer_note: pub_inputs.new_buyer_note,
            new_seller_note: pub_inputs.new_seller_note,
            new_buyer_index,
            new_seller_index,
            bal_root: new_bal_root.clone(),
            live_min_price: collar.min_price,
            live_max_price: collar.max_price,
        }
        .publish(&env);

        Ok(SettlementReceipt {
            epoch_id: pub_inputs.epoch_id,
            new_buyer_index,
            new_seller_index,
            new_bal_root,
            live_min_price: collar.min_price,
            live_max_price: collar.max_price,
        })
    }

    /// Withdraws a settled shielded balance note to an L1 Stellar address under ML-DSA-65 authority.
    /// Verifies the Depth-8 CAP-75 Poseidon Merkle proof directly on-chain (no second ZK circuit).
    #[allow(clippy::too_many_arguments)]
    pub fn withdraw_margin(
        env: Env,
        to: Address,
        desk_id: u64,
        quote_bal: i128,
        base_bal: i128,
        note_salt: U256,
        merkle_path: Vec<U256>,
        path_indices: Vec<u32>,
        ml_dsa_sig: BytesN<3309>,
    ) -> Result<U256, VeilError> {
        let cfg = load_config(&env)?;
        extend_instance(&env);

        if quote_bal < 0 || base_bal < 0 || (quote_bal == 0 && base_bal == 0) {
            return Err(VeilError::InvalidAmount);
        }
        if quote_bal > u64::MAX as i128 || base_bal > u64::MAX as i128 {
            return Err(VeilError::AmountExceeds64Bit);
        }
        ensure_in_fr(&env, &note_salt)?;

        let store = env.storage().persistent();
        let desk: DeskInfo = store
            .get(&DataKey::DeskInfo(desk_id))
            .ok_or(VeilError::DeskNotRegistered)?;

        let msg = build_withdraw_msg(&env, &to, desk_id, quote_bal, base_bal, &note_salt);
        let ctx = Bytes::from_slice(&env, CTX_WITHDRAW);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        let poseidon = PoseidonEngine::new(&env);
        let note_leaf =
            poseidon.note_commitment(desk_id, quote_bal as u64, base_bal as u64, &note_salt)?;
        let nullifier = poseidon.note_nullifier(desk_id, &note_salt, &note_leaf)?;
        if store.has(&DataKey::NullifierSpent(nullifier.clone())) {
            return Err(VeilError::NullifierAlreadySpent);
        }

        let computed_root =
            compute_bal_root_from_path(&poseidon, note_leaf, &merkle_path, &path_indices)?;
        if !store
            .get(&DataKey::KnownBalRoot(computed_root))
            .unwrap_or(false)
        {
            return Err(VeilError::InvalidMerkleRoot);
        }

        // Effects before external token transfers.
        set_persistent(&env, &DataKey::NullifierSpent(nullifier.clone()), &true);

        let self_addr = env.current_contract_address();
        let to_muxed: MuxedAddress = to.clone().into();
        if quote_bal > 0 {
            token::TokenClient::new(&env, &cfg.quote_token)
                .transfer(&self_addr, &to_muxed, &quote_bal);
        }
        if base_bal > 0 {
            token::TokenClient::new(&env, &cfg.base_token)
                .transfer(&self_addr, &to_muxed, &base_bal);
        }

        MarginWithdrawnEvent {
            desk_id,
            to,
            nullifier: nullifier.clone(),
            quote_bal,
            base_bal,
        }
        .publish(&env);

        Ok(nullifier)
    }

    // =========================================================================
    // READ-ONLY VIEW FUNCTIONS (UI & Independent Verifier CLI)
    // =========================================================================

    pub fn get_config(env: Env) -> Result<ClearinghouseConfig, VeilError> {
        load_config(&env)
    }

    pub fn get_vk(env: Env) -> Result<Groth16Vk, VeilError> {
        load_vk(&env)
    }

    pub fn get_state(env: Env) -> Result<ClearinghouseState, VeilError> {
        let store = env.storage().persistent();
        Ok(ClearinghouseState {
            asp_root: store
                .get(&DataKey::AspRoot)
                .ok_or(VeilError::NotInitialized)?,
            asp_next_index: store
                .get(&DataKey::AspNextIndex)
                .ok_or(VeilError::NotInitialized)?,
            quote_root: store
                .get(&DataKey::QuoteRoot)
                .ok_or(VeilError::NotInitialized)?,
            quote_next_index: store
                .get(&DataKey::QuoteNextIndex)
                .ok_or(VeilError::NotInitialized)?,
            bal_root: store
                .get(&DataKey::BalRoot)
                .ok_or(VeilError::NotInitialized)?,
            bal_next_index: store
                .get(&DataKey::BalNextIndex)
                .ok_or(VeilError::NotInitialized)?,
            total_settlements: store.get(&DataKey::TotalSettlements).unwrap_or(0),
        })
    }

    pub fn get_live_collar(env: Env) -> Result<LiveCollar, VeilError> {
        let cfg = load_config(&env)?;
        fetch_live_collar(&env, &cfg)
    }

    pub fn get_desk_info(env: Env, desk_id: u64) -> Option<DeskInfo> {
        env.storage().persistent().get(&DataKey::DeskInfo(desk_id))
    }

    pub fn is_nullifier_spent(env: Env, nullifier: U256) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::NullifierSpent(nullifier))
            .unwrap_or(false)
    }

    pub fn is_quote_nullifier_spent(env: Env, quote_nullifier: U256) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::QuoteNullifierSpent(quote_nullifier))
            .unwrap_or(false)
    }

    pub fn is_known_bal_root(env: Env, root: U256) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::KnownBalRoot(root))
            .unwrap_or(false)
    }

    pub fn is_known_quote_root(env: Env, root: U256) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::KnownQuoteRoot(root))
            .unwrap_or(false)
    }
}
