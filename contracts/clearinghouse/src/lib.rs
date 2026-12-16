//! # VEIL-30 Clearinghouse (`veil30-clearinghouse` v3 Hardened)
//!
//! Institutional dark Request-For-Quote (RFQ) and tokenized treasury clearinghouse
//! engineered natively for **Stellar Protocol 30 ("Bell")**.
//!
//! ## v3 Cryptographic & Protocol Hardening
//! - **CAP-84 Two-Way `MuxedAddress` (`W...`/`M...`)**: Zero-reserve multi-desk custody routing
//!   on BOTH `deposit_margin` and `withdraw_margin` (with ML-DSA-65 signed destination muxed ID).
//! - **True Deposit -> Settle Unlinkability**: `deposit_margin` accepts only `salt_comm = H2(note_secret, note_nonce)`,
//!   never sees `note_secret`, never computes `note_nullifier`, and enforces exact transfer delta
//!   (`balance_after - balance_before == amount`) against fee-on-transfer / rebasing tokens.
//! - **Ownership- & Epoch-Bound Quotes (`CAP-87` ML-DSA-65)**: `bound_comm = H2(H2(desk_id, epoch_id), quote_body_comm)`
//!   inserted into **per-epoch** Depth-6 Quote Trees (64 quotes/epoch, 8 quotes/desk/epoch cap).
//!   `cancel_quote` requires `QuoteCommitSeen(bound_comm)` ownership proof and derives `quote_nullifier` on-chain.
//! - **Load-Bearing Updatable Depth-10 ASP Tree (1,024 desks)**: Duplicate ML-DSA public keys rejected;
//!   normal onboarding keeps an 8-root ASP history window; `revoke_desk` zeros the desk's leaf in 10
//!   Poseidon hashes and immediately clears ALL prior ASP history so sanctioned quotes cannot settle.
//! - **Native BN254 Groth16 (`g1_msm` + `pairing_check`)**: Verifies 12-public-input v3 proofs enforcing
//!   exact midpoint pricing, exact `min(buyer_size, seller_size)` anti-dust fill, Depth-10 Balance/ASP trees,
//!   live RedStone oracle collar (with future-timestamp skew bound), and emits <=128B encrypted memos.
//! - **Protocol 30 Storage TTL Hardening**: All global singleton tree state lives in Instance storage;
//!   `DeskInfo` TTL is bumped on every read; permissionless `extend_ttl()` keeps the vault alive.

#![no_std]

mod groth16;
mod merkle;
mod oracle;
mod poseidon;
mod poseidon_t3;
mod types;

#[cfg(test)]
mod test;

use crate::groth16::{validate_vk_points, verify_groth16_proof};
use crate::merkle::{
    compute_bal_root_from_path, init_epoch_quote_tree, init_trees, insert_asp_leaf,
    insert_bal_leaf, insert_epoch_quote_leaf, is_known_asp_root as check_known_asp_root,
    revoke_asp_leaf,
};
use crate::oracle::fetch_live_collar;
use crate::poseidon::{ensure_in_fr, pk_hash_from_ml_dsa_pk, PoseidonEngine};
pub use crate::types::{
    ClearinghouseConfig, ClearinghouseState, DataKey, DepositReceipt, DeskInfo, DeskOnboardingItem,
    DeskRegistrationReceipt, EpochState, Groth16Proof, Groth16Vk, LiveCollar, OraclePriceMode,
    QuoteCommitReceipt, SettlementPublicInputs, SettlementReceipt, VeilError,
    ASP_ROOT_HISTORY_SIZE, ASP_TREE_CAPACITY, ASP_TREE_DEPTH, BAL_ROOT_HISTORY_SIZE,
    BAL_TREE_CAPACITY, BAL_TREE_DEPTH, EXPECTED_PUBLIC_INPUTS, MAX_MEMO_LEN, MAX_ORACLE_AGE_SEC,
    MAX_ORACLE_FUTURE_SKEW_SEC, MAX_QUOTES_PER_DESK_PER_EPOCH, MAX_SPREAD_BPS,
    QUOTE_ROOT_HISTORY_SIZE, QUOTE_TREE_CAPACITY, QUOTE_TREE_DEPTH, TTL_BUMP, TTL_THRESHOLD,
};
use soroban_sdk::crypto::bn254::Bn254Fr;
use soroban_sdk::{
    contract, contractevent, contractimpl, token, vec, Address, Bytes, BytesN, Env, MuxedAddress,
    String, Vec, U256,
};

/// Domain-separation context for sealed quote commitments (FIPS-204 pure ML-DSA-65, v3).
pub const CTX_QUOTE: &[u8] = b"VEIL30:QUOTE:V3";
/// Domain-separation context for ownership-bound quote cancellations (v3).
pub const CTX_CANCEL: &[u8] = b"VEIL30:CANCEL:V3";
/// Domain-separation context for two-way muxed shielded balance exits (v3).
pub const CTX_WITHDRAW: &[u8] = b"VEIL30:WITHDRAW:V3";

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
pub struct DeskRevokedEvent {
    #[topic]
    pub desk_id: u64,
    pub asp_index: u32,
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
    pub epoch_id: u64,
    #[topic]
    pub desk_id: u64,
    pub quote_nullifier: U256,
}

/// Public settlement telemetry event.
/// Strictly omits desk IDs, quote commitments, trade direction, sizes, limit prices,
/// and execution price—publishing only opaque nullifiers, note commitments, roots,
/// collar bounds, and optional <=128B encrypted counterparty memos.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RfqSettledEvent {
    #[topic]
    pub epoch_id: u64,
    pub old_bal_root: U256,
    pub asp_root: U256,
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
    pub buyer_memo: Bytes,
    pub seller_memo: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarginWithdrawnEvent {
    #[topic]
    pub desk_id: u64,
    pub to: Address,
    pub to_muxed_id: Option<u64>,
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
pub fn build_commit_quote_msg(
    env: &Env,
    epoch_id: u64,
    desk_id: u64,
    quote_body_comm: &U256,
) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    msg.append(&Bytes::from_slice(env, &epoch_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&quote_body_comm.to_be_bytes());
    msg
}

/// Canonical payload signed by ML-DSA-65 under `CTX_CANCEL`:
/// `network_id (32B) || contract_strkey (56B) || epoch_id (8B BE) || desk_id (8B BE) || quote_body_comm (32B BE) || cancel_secret (32B BE)`.
pub fn build_cancel_quote_msg(
    env: &Env,
    epoch_id: u64,
    desk_id: u64,
    quote_body_comm: &U256,
    cancel_secret: &U256,
) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    msg.append(&Bytes::from_slice(env, &epoch_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&quote_body_comm.to_be_bytes());
    msg.append(&cancel_secret.to_be_bytes());
    msg
}

/// Canonical payload signed by ML-DSA-65 under `CTX_WITHDRAW`:
/// `network_id (32B) || contract_strkey (56B) || to_address_strkey (56B) || has_id (1B: 0 or 1) || muxed_id (8B BE, 0 if None) || desk_id (8B BE) || quote_bal (16B BE) || base_bal (16B BE) || note_secret (32B BE) || note_nonce (32B BE)`.
#[allow(clippy::too_many_arguments)]
pub fn build_withdraw_msg(
    env: &Env,
    to: &MuxedAddress,
    desk_id: u64,
    quote_bal: i128,
    base_bal: i128,
    note_secret: &U256,
    note_nonce: &U256,
) -> Bytes {
    let (has_id, muxed_id): (u8, u64) = match to.id() {
        Some(id) => (1u8, id),
        None => (0u8, 0u64),
    };
    let mut msg = Bytes::new(env);
    msg.append(&Bytes::from(env.ledger().network_id()));
    append_str_ascii(env, &mut msg, &env.current_contract_address().to_string());
    append_str_ascii(env, &mut msg, &to.address().to_string());
    msg.append(&Bytes::from_slice(env, &[has_id]));
    msg.append(&Bytes::from_slice(env, &muxed_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &desk_id.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &quote_bal.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &base_bal.to_be_bytes()));
    msg.append(&note_secret.to_be_bytes());
    msg.append(&note_nonce.to_be_bytes());
    msg
}

/// Bumps instance storage TTL so configuration, VK, and all singleton tree metadata remain live.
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

/// Reads `DeskInfo(desk_id)` and refreshes its Persistent TTL on every operational touch.
fn load_desk_and_bump_ttl(env: &Env, desk_id: u64) -> Result<DeskInfo, VeilError> {
    let store = env.storage().persistent();
    let key = DataKey::DeskInfo(desk_id);
    let desk: DeskInfo = store.get(&key).ok_or(VeilError::DeskNotRegistered)?;
    store.extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    Ok(desk)
}

fn ensure_desk_not_revoked(env: &Env, desk_id: u64) -> Result<(), VeilError> {
    if env
        .storage()
        .persistent()
        .get(&DataKey::DeskRevoked(desk_id))
        .unwrap_or(false)
    {
        return Err(VeilError::DeskRevoked);
    }
    Ok(())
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
/// Rejects duplicate `desk_id` AND duplicate `ml_dsa_pk` (`PkHashUsed`).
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
    if store.has(&DataKey::PkHashUsed(pk_hash.clone())) {
        return Err(VeilError::DuplicatePublicKey);
    }

    let leaf = poseidon.asp_leaf(desk_id, &pk_hash)?;
    let (asp_index, new_asp_root) = insert_asp_leaf(env, poseidon, leaf)?;

    let info = DeskInfo {
        desk_id,
        pk_hash: pk_hash.clone(),
        asp_index,
        ml_dsa_pk,
    };
    set_persistent(env, &DataKey::DeskInfo(desk_id), &info);
    set_persistent(env, &DataKey::PkHashUsed(pk_hash.clone()), &true);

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

/// Immutable per-epoch opener: rejects overwriting any existing epoch and initializes a fresh
/// Depth-6 per-epoch Quote Tree (64 quotes/epoch).
fn open_epoch_internal(env: &Env, epoch_id: u64, deadline_ts: u64) -> Result<(), VeilError> {
    let store = env.storage().persistent();
    if store.has(&DataKey::EpochDeadline(epoch_id)) {
        return Err(VeilError::EpochAlreadyExists);
    }
    if deadline_ts < env.ledger().timestamp() {
        return Err(VeilError::EpochExpired);
    }
    set_persistent(env, &DataKey::EpochDeadline(epoch_id), &deadline_ts);
    let _ = init_epoch_quote_tree(env, epoch_id)?;
    env.storage()
        .instance()
        .set(&DataKey::LatestEpochId, &epoch_id);
    Ok(())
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
    /// Enforces bounded spread (`1..=1,000 bps`), bounded oracle staleness (`1..=86,400s`),
    /// positive `min_deposit_amount`, distinct quote/base tokens, non-identity BN254 curve
    /// validation on all VK points, and initializes all three CAP-75 Poseidon Merkle trees.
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
            || max_spread_bps > MAX_SPREAD_BPS
            || max_oracle_age_sec == 0
            || max_oracle_age_sec > MAX_ORACLE_AGE_SEC
            || min_deposit_amount <= 0
            || quote_token == base_token
        {
            return Err(VeilError::InvalidConfig);
        }

        validate_vk_points(&env, &vk)?;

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
        let inst = env.storage().instance();
        inst.set(&DataKey::Config, &cfg);
        inst.set(&DataKey::VerificationKey, &vk);
        inst.set(&DataKey::TotalSettlements, &0u64);
        inst.set(&DataKey::LatestEpochId, &0u64);

        let poseidon = PoseidonEngine::new(&env);
        let _ = init_trees(&env, &poseidon)?;
        extend_instance(&env);
        Ok(())
    }

    /// Permissionless TTL refresher keeping Instance metadata and the latest Balance root live.
    pub fn extend_ttl(env: Env) -> Result<(), VeilError> {
        let _ = load_config(&env)?;
        extend_instance(&env);
        if let Some(bal_root) = env
            .storage()
            .instance()
            .get::<DataKey, U256>(&DataKey::BalRoot)
        {
            let key = DataKey::KnownBalRoot(bal_root);
            let pstore = env.storage().persistent();
            if pstore.has(&key) {
                pstore.extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
            }
        }
        Ok(())
    }

    /// Registers a single institutional desk with its unique NIST FIPS-204 ML-DSA-65 public key.
    /// Inserts `Poseidon2(desk_id, pk_hash)` into the updatable Depth-10 ASP tree and appends the
    /// new root to the 8-slot ASP root history window.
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

    /// Immediately revokes a sanctioned/offboarded institutional desk from the ASP compliance tree.
    ///
    /// Zeros the desk's leaf in the Depth-10 ASP tree (10 Poseidon hashes), marks `DeskRevoked`,
    /// and **clears ALL prior ASP root history** so any previously committed quotes from the
    /// revoked desk immediately fail settlement (`AspRootMismatch`).
    pub fn revoke_desk(env: Env, desk_id: u64) -> Result<U256, VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);

        let desk = load_desk_and_bump_ttl(&env, desk_id)?;
        ensure_desk_not_revoked(&env, desk_id)?;

        let poseidon = PoseidonEngine::new(&env);
        let new_asp_root = revoke_asp_leaf(&env, &poseidon, desk.asp_index)?;
        set_persistent(&env, &DataKey::DeskRevoked(desk_id), &true);

        DeskRevokedEvent {
            desk_id,
            asp_index: desk.asp_index,
            asp_root: new_asp_root.clone(),
        }
        .publish(&env);

        Ok(new_asp_root)
    }

    /// Atomically onboards a batch of institutional desks and opens a new immutable RFQ epoch.
    /// Reuses a single `PoseidonEngine` across all ASP insertions to minimize CPU cost.
    pub fn bootstrap_session(
        env: Env,
        desks: Vec<DeskOnboardingItem>,
        epoch_id: u64,
        deadline_ts: u64,
    ) -> Result<Vec<DeskRegistrationReceipt>, VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);

        open_epoch_internal(&env, epoch_id, deadline_ts)?;

        let poseidon = PoseidonEngine::new(&env);
        let mut receipts = Vec::new(&env);
        for item in desks.iter() {
            let receipt = register_desk_internal(&env, &poseidon, item.desk_id, item.ml_dsa_pk)?;
            receipts.push_back(receipt);
        }
        Ok(receipts)
    }

    /// Opens a brand-new immutable RFQ settlement epoch with its own Depth-6 Quote Tree (64 quotes).
    /// Rejects overwriting an already-created epoch (`EpochAlreadyExists`).
    pub fn open_epoch(env: Env, epoch_id: u64, deadline_ts: u64) -> Result<(), VeilError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();
        extend_instance(&env);
        open_epoch_internal(&env, epoch_id, deadline_ts)
    }

    /// Deposits quote or base collateral via a zero-reserve CAP-84 `W...` muxed contract address.
    ///
    /// True Deposit -> Settle Unlinkability (v3):
    /// - Accepts ONLY `salt_comm = H2(note_secret, note_nonce)`; NEVER receives `note_secret`
    ///   and NEVER computes or stores `note_nullifier`.
    /// - Deduplicates via `DepositCommUsed(note_comm)`.
    /// - Enforces exact received balance delta (`balance_after - balance_before == amount`)
    ///   protecting against fee-on-transfer or rebasing tokens.
    pub fn deposit_margin(
        env: Env,
        from: Address,
        desk_muxed: MuxedAddress,
        is_base: bool,
        amount: i128,
        salt_comm: U256,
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
        let self_addr = env.current_contract_address();
        if desk_muxed.address() != self_addr {
            return Err(VeilError::InvalidMuxedTarget);
        }
        let desk_id = desk_muxed.id().ok_or(VeilError::MissingMuxedId)?;

        let _ = load_desk_and_bump_ttl(&env, desk_id)?;
        ensure_desk_not_revoked(&env, desk_id)?;

        if salt_comm == U256::from_u32(&env, 0) {
            return Err(VeilError::ZeroNoteSalt);
        }
        ensure_in_fr(&env, &salt_comm)?;

        let (quote_bal, base_bal) = if is_base {
            (0u64, amount as u64)
        } else {
            (amount as u64, 0u64)
        };

        let poseidon = PoseidonEngine::new(&env);
        let note_comm = poseidon.note_commitment(desk_id, quote_bal, base_bal, &salt_comm)?;
        if env
            .storage()
            .persistent()
            .has(&DataKey::DepositCommUsed(note_comm.clone()))
        {
            return Err(VeilError::NoteSaltAlreadyUsed);
        }

        // Effects before external token transfer.
        let (leaf_index, new_bal_root) = insert_bal_leaf(&env, &poseidon, note_comm.clone())?;
        set_persistent(&env, &DataKey::DepositCommUsed(note_comm.clone()), &true);

        from.require_auth();
        let token_addr = if is_base {
            &cfg.base_token
        } else {
            &cfg.quote_token
        };
        let token_client = token::TokenClient::new(&env, token_addr);
        let bal_before = token_client.balance(&self_addr);
        token_client.transfer(&from, &desk_muxed, &amount);
        let bal_after = token_client.balance(&self_addr);
        if bal_after.checked_sub(bal_before) != Some(amount) {
            return Err(VeilError::UnexpectedTransferAmount);
        }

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

    /// Commits a sealed RFQ quote authenticated by CAP-87 NIST FIPS-204 ML-DSA-65 (`VEIL30:QUOTE:V3`).
    ///
    /// Enforces desk registration & active ASP status (`!DeskRevoked`), open & unexpired epoch,
    /// per-desk-per-epoch quote cap (`< 8`), computes `bound_comm = H2(H2(desk_id, epoch_id), quote_body_comm)`
    /// on-chain, inserts into `epoch_id`'s Depth-6 Quote Tree, and records ownership in `QuoteCommitSeen`.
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

        let desk = load_desk_and_bump_ttl(&env, desk_id)?;
        ensure_desk_not_revoked(&env, desk_id)?;

        let count_key = DataKey::DeskEpochQuoteCount(epoch_id, desk_id);
        let cur_count: u32 = store.get(&count_key).unwrap_or(0);
        if cur_count >= MAX_QUOTES_PER_DESK_PER_EPOCH {
            return Err(VeilError::DeskEpochQuoteCapExceeded);
        }

        let msg = build_commit_quote_msg(&env, epoch_id, desk_id, &quote_body_comm);
        let ctx = Bytes::from_slice(&env, CTX_QUOTE);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        let poseidon = PoseidonEngine::new(&env);
        let bound_comm = poseidon.bound_quote_comm(desk_id, epoch_id, &quote_body_comm)?;
        if store.has(&DataKey::QuoteCommitSeen(bound_comm.clone())) {
            return Err(VeilError::QuoteAlreadyCommitted);
        }

        let (quote_index, new_quote_root) =
            insert_epoch_quote_leaf(&env, &poseidon, epoch_id, bound_comm.clone())?;
        set_persistent(&env, &DataKey::QuoteCommitSeen(bound_comm.clone()), &true);
        set_persistent(&env, &count_key, &(cur_count + 1));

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

    /// Ownership-bound post-quantum quote cancellation authenticated by ML-DSA-65 (`VEIL30:CANCEL:V3`).
    ///
    /// Recomputes `bound_comm = H2(H2(desk_id, epoch_id), quote_body_comm)` and REQUIRES
    /// `QuoteCommitSeen(bound_comm)` exists (eliminating cross-desk cancellation DoS), then
    /// derives `quote_nullifier = H2(bound_comm, cancel_secret)` on-chain and marks it spent.
    pub fn cancel_quote(
        env: Env,
        epoch_id: u64,
        desk_id: u64,
        quote_body_comm: U256,
        cancel_secret: U256,
        ml_dsa_sig: BytesN<3309>,
    ) -> Result<U256, VeilError> {
        let _cfg = load_config(&env)?;
        extend_instance(&env);
        ensure_in_fr(&env, &quote_body_comm)?;
        ensure_in_fr(&env, &cancel_secret)?;
        if cancel_secret == U256::from_u32(&env, 0) {
            return Err(VeilError::ZeroNoteSalt);
        }

        let desk = load_desk_and_bump_ttl(&env, desk_id)?;
        ensure_desk_not_revoked(&env, desk_id)?;

        let msg = build_cancel_quote_msg(&env, epoch_id, desk_id, &quote_body_comm, &cancel_secret);
        let ctx = Bytes::from_slice(&env, CTX_CANCEL);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        let poseidon = PoseidonEngine::new(&env);
        let bound_comm = poseidon.bound_quote_comm(desk_id, epoch_id, &quote_body_comm)?;
        let store = env.storage().persistent();
        if !store.has(&DataKey::QuoteCommitSeen(bound_comm.clone())) {
            return Err(VeilError::QuoteNotFound);
        }

        let quote_nullifier = poseidon.quote_nullifier(&bound_comm, &cancel_secret)?;
        if store.has(&DataKey::QuoteNullifierSpent(quote_nullifier.clone())) {
            return Err(VeilError::QuoteNullifierSpent);
        }

        set_persistent(
            &env,
            &DataKey::QuoteNullifierSpent(quote_nullifier.clone()),
            &true,
        );
        QuoteCancelledEvent {
            epoch_id,
            desk_id,
            quote_nullifier: quote_nullifier.clone(),
        }
        .publish(&env);
        Ok(quote_nullifier)
    }

    /// Executes an atomic unlinkable zero-knowledge RFQ settlement over 12 public inputs
    /// with optional <=128-byte encrypted counterparty memos.
    ///
    /// Verification pipeline:
    /// 1. Memo length guard (`<= 128B` each), canonical BN254 `Fr` checks, capacity (`bal_next + 2 <= 1,024`)
    /// 2. CAP-88 safe epoch deadline (`timestamp <= deadline`)
    /// 3. Historical `KnownBalRoot`, per-epoch `KnownEpochQuoteRoot(epoch_id, quote_root)`, and active ASP history check
    /// 4. Distinctness and unspent status of all 4 nullifiers (2 quote + 2 balance)
    /// 5. Live RedStone price collar containment (`live_min <= proof_min <= proof_max <= live_max`, bounded skew)
    /// 6. Native BN254 Groth16 `g1_msm` + `pairing_check`
    /// 7. Atomic nullifier consumption, dual Depth-10 Balance tree insertions, and encrypted memo telemetry
    pub fn settle_rfq(
        env: Env,
        proof: Groth16Proof,
        pub_inputs: SettlementPublicInputs,
        buyer_memo: Bytes,
        seller_memo: Bytes,
    ) -> Result<SettlementReceipt, VeilError> {
        let cfg = load_config(&env)?;
        let vk = load_vk(&env)?;
        extend_instance(&env);

        if buyer_memo.len() > MAX_MEMO_LEN || seller_memo.len() > MAX_MEMO_LEN {
            return Err(VeilError::InvalidMemo);
        }

        ensure_in_fr(&env, &pub_inputs.old_bal_root)?;
        ensure_in_fr(&env, &pub_inputs.asp_root)?;
        ensure_in_fr(&env, &pub_inputs.quote_root)?;
        ensure_in_fr(&env, &pub_inputs.buyer_quote_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.seller_quote_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.buyer_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.seller_nullifier)?;
        ensure_in_fr(&env, &pub_inputs.new_buyer_note)?;
        ensure_in_fr(&env, &pub_inputs.new_seller_note)?;

        let inst = env.storage().instance();
        let store = env.storage().persistent();

        let bal_next: u32 = inst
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
            .get(&DataKey::KnownEpochQuoteRoot(
                pub_inputs.epoch_id,
                pub_inputs.quote_root.clone(),
            ))
            .unwrap_or(false)
        {
            return Err(VeilError::UnknownQuoteRoot);
        }
        if !check_known_asp_root(&env, &pub_inputs.asp_root) {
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

        let prev_count: u64 = inst.get(&DataKey::TotalSettlements).unwrap_or(0);
        inst.set(&DataKey::TotalSettlements, &(prev_count + 1));

        RfqSettledEvent {
            epoch_id: pub_inputs.epoch_id,
            old_bal_root: pub_inputs.old_bal_root,
            asp_root: pub_inputs.asp_root,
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
            buyer_memo,
            seller_memo,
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

    /// Withdraws a shielded balance note to any L1 or CAP-84 `MuxedAddress` (`W...`/`M...`)
    /// under ML-DSA-65 authority (`VEIL30:WITHDRAW:V3`).
    ///
    /// Recomputes `salt_comm = H2(note_secret, note_nonce)`, `note_comm`, verifies the Depth-10
    /// Merkle path against `KnownBalRoot`, consumes `nullifier = H2(H2(desk_id, note_secret), note_comm)`,
    /// and transfers quote & base balances directly to `to: MuxedAddress`.
    #[allow(clippy::too_many_arguments)]
    pub fn withdraw_margin(
        env: Env,
        to: MuxedAddress,
        desk_id: u64,
        quote_bal: i128,
        base_bal: i128,
        note_secret: U256,
        note_nonce: U256,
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
        if note_secret == U256::from_u32(&env, 0) {
            return Err(VeilError::ZeroNoteSalt);
        }
        ensure_in_fr(&env, &note_secret)?;
        ensure_in_fr(&env, &note_nonce)?;

        let desk = load_desk_and_bump_ttl(&env, desk_id)?;

        let msg = build_withdraw_msg(
            &env,
            &to,
            desk_id,
            quote_bal,
            base_bal,
            &note_secret,
            &note_nonce,
        );
        let ctx = Bytes::from_slice(&env, CTX_WITHDRAW);
        env.crypto()
            .ml_dsa_65_verify(&desk.ml_dsa_pk, &msg, &ml_dsa_sig, &ctx);

        let poseidon = PoseidonEngine::new(&env);
        let salt_comm = poseidon.salt_commitment(&note_secret, &note_nonce)?;
        let note_leaf =
            poseidon.note_commitment(desk_id, quote_bal as u64, base_bal as u64, &salt_comm)?;
        let nullifier = poseidon.note_nullifier(desk_id, &note_secret, &note_leaf)?;

        let store = env.storage().persistent();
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
        if quote_bal > 0 {
            token::TokenClient::new(&env, &cfg.quote_token).transfer(&self_addr, &to, &quote_bal);
        }
        if base_bal > 0 {
            token::TokenClient::new(&env, &cfg.base_token).transfer(&self_addr, &to, &base_bal);
        }

        MarginWithdrawnEvent {
            desk_id,
            to: to.address(),
            to_muxed_id: to.id(),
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
        let inst = env.storage().instance();
        let pstore = env.storage().persistent();
        let latest_epoch_id: u64 = inst.get(&DataKey::LatestEpochId).unwrap_or(0);
        let quote_empty_root: U256 = inst
            .get(&DataKey::QuoteEmptyRoot)
            .ok_or(VeilError::NotInitialized)?;
        let quote_root: U256 = pstore
            .get(&DataKey::EpochQuoteRoot(latest_epoch_id))
            .unwrap_or(quote_empty_root);
        let quote_next_index: u32 = pstore
            .get(&DataKey::EpochQuoteNextIndex(latest_epoch_id))
            .unwrap_or(0);

        Ok(ClearinghouseState {
            asp_root: inst
                .get(&DataKey::AspRoot)
                .ok_or(VeilError::NotInitialized)?,
            asp_next_index: inst
                .get(&DataKey::AspNextIndex)
                .ok_or(VeilError::NotInitialized)?,
            latest_epoch_id,
            quote_root,
            quote_next_index,
            bal_root: inst
                .get(&DataKey::BalRoot)
                .ok_or(VeilError::NotInitialized)?,
            bal_next_index: inst
                .get(&DataKey::BalNextIndex)
                .ok_or(VeilError::NotInitialized)?,
            total_settlements: inst.get(&DataKey::TotalSettlements).unwrap_or(0),
        })
    }

    pub fn get_epoch_state(env: Env, epoch_id: u64) -> Option<EpochState> {
        let pstore = env.storage().persistent();
        let deadline_ts: u64 = pstore.get(&DataKey::EpochDeadline(epoch_id))?;
        let quote_root: U256 = pstore.get(&DataKey::EpochQuoteRoot(epoch_id))?;
        let quote_next_index: u32 = pstore
            .get(&DataKey::EpochQuoteNextIndex(epoch_id))
            .unwrap_or(0);
        Some(EpochState {
            epoch_id,
            deadline_ts,
            quote_root,
            quote_next_index,
        })
    }

    pub fn get_live_collar(env: Env) -> Result<LiveCollar, VeilError> {
        let cfg = load_config(&env)?;
        fetch_live_collar(&env, &cfg)
    }

    pub fn get_desk_info(env: Env, desk_id: u64) -> Option<DeskInfo> {
        env.storage().persistent().get(&DataKey::DeskInfo(desk_id))
    }

    pub fn is_desk_revoked(env: Env, desk_id: u64) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::DeskRevoked(desk_id))
            .unwrap_or(false)
    }

    pub fn is_known_asp_root(env: Env, root: U256) -> bool {
        check_known_asp_root(&env, &root)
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

    pub fn is_known_epoch_quote_root(env: Env, epoch_id: u64, root: U256) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::KnownEpochQuoteRoot(epoch_id, root))
            .unwrap_or(false)
    }
}
