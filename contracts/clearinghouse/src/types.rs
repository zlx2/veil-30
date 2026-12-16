use soroban_sdk::crypto::bn254::{Bn254G1Affine, Bn254G2Affine};
use soroban_sdk::{contracterror, contracttype, Address, BytesN, String, Vec, U256};

// End-to-end tree depths & capacities (aligned with DarkRFQSettle.circom v3)
pub const BAL_TREE_DEPTH: u32 = 10;
pub const ASP_TREE_DEPTH: u32 = 10;
pub const QUOTE_TREE_DEPTH: u32 = 6;
pub const BAL_TREE_CAPACITY: u32 = 1 << BAL_TREE_DEPTH; // 1,024 notes
pub const ASP_TREE_CAPACITY: u32 = 1 << ASP_TREE_DEPTH; // 1,024 institutional desks
pub const QUOTE_TREE_CAPACITY: u32 = 1 << QUOTE_TREE_DEPTH; // 64 sealed quotes per epoch

// Root ring buffer capacities
pub const BAL_ROOT_HISTORY_SIZE: u32 = 32;
pub const ASP_ROOT_HISTORY_SIZE: u32 = 8;
pub const QUOTE_ROOT_HISTORY_SIZE: u32 = 16;

// Protocol security limits
pub const MAX_QUOTES_PER_DESK_PER_EPOCH: u32 = 8;
pub const MAX_MEMO_LEN: u32 = 128;
pub const MAX_SPREAD_BPS: u32 = 1_000; // Max +/- 10% oracle collar
pub const MAX_ORACLE_AGE_SEC: u64 = 86_400; // Max 24h oracle staleness window
pub const MAX_ORACLE_FUTURE_SKEW_SEC: u64 = 300; // Max +5m future timestamp skew

// Fixed-point & circuit constants
pub const PRICE_SCALE: u128 = 10_000_000;
pub const REDSTONE_DECIMALS_SCALE: u128 = 100_000_000;
pub const EXPECTED_PUBLIC_INPUTS: u32 = 12;

// Soroban Protocol 30 TTL parameters (~1 day threshold, ~30 day bump at ~5s/ledger)
pub const TTL_THRESHOLD: u32 = 17_280;
pub const TTL_BUMP: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VeilError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidConfig = 3,
    InvalidVkLength = 4,
    DeskAlreadyRegistered = 5,
    DeskNotRegistered = 6,
    AspTreeFull = 7,
    BalTreeFull = 8,
    InvalidMuxedTarget = 9,
    MissingMuxedId = 10,
    InvalidAmount = 11,
    AmountExceeds64Bit = 12,
    FieldElementOverflow = 13,
    ZeroNoteSalt = 14,
    NoteSaltAlreadyUsed = 15,
    EpochNotOpen = 16,
    EpochExpired = 17,
    QuoteAlreadyCommitted = 18,
    QuoteTreeFull = 19,
    UnknownQuoteRoot = 20,
    QuoteNullifierSpent = 21,
    UnknownBalRoot = 22,
    AspRootMismatch = 23,
    NullifierAlreadySpent = 24,
    IdenticalNullifiers = 25,
    OraclePriceUnavailable = 26,
    OraclePriceStale = 27,
    OracleCollarViolation = 28,
    InvalidGroth16Proof = 29,
    InvalidMerklePath = 30,
    InvalidMerkleRoot = 31,
    DepositBelowMinimum = 32,
    DeskRevoked = 33,
    DuplicatePublicKey = 34,
    EpochAlreadyExists = 35,
    QuoteNotFound = 36,
    DeskEpochQuoteCapExceeded = 37,
    InvalidMemo = 38,
    InvalidOracleTimestamp = 39,
    UnexpectedTransferAmount = 40,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum OraclePriceMode {
    InverseUsd = 0,
    DirectUsd = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groth16Vk {
    pub alpha: Bn254G1Affine,
    pub beta: Bn254G2Affine,
    pub gamma: Bn254G2Affine,
    pub delta: Bn254G2Affine,
    pub ic: Vec<Bn254G1Affine>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groth16Proof {
    pub a: Bn254G1Affine,
    pub b: Bn254G2Affine,
    pub c: Bn254G1Affine,
}

/// 12 public inputs matching hardened DarkRFQSettle.circom v3 (zero counterparty identity leakage).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementPublicInputs {
    pub old_bal_root: U256,
    pub asp_root: U256,
    pub quote_root: U256,
    pub epoch_id: u64,
    pub buyer_quote_nullifier: U256,
    pub seller_quote_nullifier: U256,
    pub proof_min_price: u64,
    pub proof_max_price: u64,
    pub buyer_nullifier: U256,
    pub seller_nullifier: U256,
    pub new_buyer_note: U256,
    pub new_seller_note: U256,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClearinghouseConfig {
    pub admin: Address,
    pub quote_token: Address,
    pub base_token: Address,
    pub oracle: Address,
    pub oracle_feed_id: String,
    pub oracle_mode: OraclePriceMode,
    pub max_spread_bps: u32,
    pub max_oracle_age_sec: u64,
    pub min_deposit_amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClearinghouseState {
    pub asp_root: U256,
    pub asp_next_index: u32,
    pub latest_epoch_id: u64,
    pub quote_root: U256,
    pub quote_next_index: u32,
    pub bal_root: U256,
    pub bal_next_index: u32,
    pub total_settlements: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochState {
    pub epoch_id: u64,
    pub deadline_ts: u64,
    pub quote_root: U256,
    pub quote_next_index: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveCollar {
    pub raw_oracle_price: U256,
    pub oracle_write_ts_ms: u64,
    pub oracle_package_ts_ms: u64,
    pub fair_price: u64,
    pub min_price: u64,
    pub max_price: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepositReceipt {
    pub desk_id: u64,
    pub leaf_index: u32,
    pub note_commitment: U256,
    pub new_bal_root: U256,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeskRegistrationReceipt {
    pub desk_id: u64,
    pub asp_index: u32,
    pub pk_hash: U256,
    pub new_asp_root: U256,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuoteCommitReceipt {
    pub epoch_id: u64,
    pub desk_id: u64,
    pub quote_index: u32,
    pub bound_quote_comm: U256,
    pub new_quote_root: U256,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementReceipt {
    pub epoch_id: u64,
    pub new_buyer_index: u32,
    pub new_seller_index: u32,
    pub new_bal_root: U256,
    pub live_min_price: u64,
    pub live_max_price: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeskInfo {
    pub desk_id: u64,
    pub pk_hash: U256,
    pub asp_index: u32,
    pub ml_dsa_pk: BytesN<1952>,
}

/// Batch onboarding tuple used by `bootstrap_session` to onboard desks + open an epoch atomically.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeskOnboardingItem {
    pub desk_id: u64,
    pub ml_dsa_pk: BytesN<1952>,
}

/// Storage keys (NEVER use MuxedAddress as a storage key; always extract u64 desk_id).
/// Global singleton tree state lives in Instance storage; unbounded maps live in Persistent storage.
#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    // --- INSTANCE STORAGE (extended atomically on every mutating call & extend_ttl) ---
    Config,
    VerificationKey,
    // Updatable Depth-10 ASP Tree singleton state & 8-root history
    AspRoot,
    AspNextIndex,
    AspZero(u32),
    AspRootHistory(u32),
    AspRootHistoryIdx,
    // Shared empty zero-hashes for Depth-6 Per-Epoch Quote Trees
    QuoteZero(u32),
    QuoteEmptyRoot,
    // Incremental Depth-10 Shielded Balance Tree singleton state
    BalRoot,
    BalNextIndex,
    BalFilledSubtree(u32),
    BalZero(u32),
    BalRootHistoryIdx,
    // Telemetry & latest epoch pointer
    TotalSettlements,
    LatestEpochId,

    // --- PERSISTENT STORAGE (unbounded per-entity / per-epoch entries with explicit TTL bumps) ---
    // Sparse updatable ASP nodes (level 0..9, index 0..1023)
    AspNode(u32, u32),
    // Institutional Registry & Revocation
    DeskInfo(u64),
    DeskRevoked(u64),
    PkHashUsed(U256),
    // Per-Epoch Immutable Deadlines & Depth-6 Quote Trees (64 quotes/epoch)
    EpochDeadline(u64),
    EpochQuoteRoot(u64),
    EpochQuoteNextIndex(u64),
    EpochQuoteFilledSubtree(u64, u32),
    EpochQuoteRootHistory(u64, u32),
    EpochQuoteRootHistoryIdx(u64),
    KnownEpochQuoteRoot(u64, U256),
    DeskEpochQuoteCount(u64, u64),
    // Quote ownership & nullifiers
    QuoteCommitSeen(U256),
    QuoteNullifierSpent(U256),
    // Shielded Balance Root History & Nullifiers / Deposit Deduplication
    BalRootHistory(u32),
    KnownBalRoot(U256),
    NullifierSpent(U256),
    DepositCommUsed(U256),
}
