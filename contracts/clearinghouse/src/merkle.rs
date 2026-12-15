//! On-chain CAP-75 Poseidon incremental Merkle trees (ASP Depth 4, Quote Depth 4, Balance Depth 8)
//! with historical root ring buffers and automatic Soroban persistent storage `extend_ttl`.

use crate::poseidon::PoseidonEngine;
use crate::types::{
    DataKey, VeilError, ASP_TREE_CAPACITY, ASP_TREE_DEPTH, BAL_ROOT_HISTORY_SIZE,
    BAL_TREE_CAPACITY, BAL_TREE_DEPTH, QUOTE_ROOT_HISTORY_SIZE, QUOTE_TREE_CAPACITY,
    QUOTE_TREE_DEPTH, TTL_BUMP, TTL_THRESHOLD,
};
use soroban_sdk::{Env, Vec, U256};

fn set_p<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(env: &Env, key: &DataKey, val: &V) {
    let store = env.storage().persistent();
    store.set(key, val);
    store.extend_ttl(key, TTL_THRESHOLD, TTL_BUMP);
}

/// Initialize all three CAP-75 Poseidon incremental Merkle trees:
/// - ASP Whitelist Tree (depth 4, 16 institutional desks)
/// - Unlinkable Quote Tree (depth 4, 16 sealed quotes)
/// - Shielded Balance Tree (depth 8, 256 shielded notes)
pub fn init_trees(env: &Env, poseidon: &PoseidonEngine) -> Result<(U256, U256, U256), VeilError> {
    // ASP Tree (depth 4)
    let mut asp_zero = U256::from_u32(env, 0);
    for level in 0..ASP_TREE_DEPTH {
        set_p(env, &DataKey::AspZero(level), &asp_zero);
        set_p(env, &DataKey::AspFilledSubtree(level), &asp_zero);
        asp_zero = poseidon.hash2(&asp_zero, &asp_zero)?;
    }
    set_p(env, &DataKey::AspRoot, &asp_zero);
    set_p(env, &DataKey::AspNextIndex, &0u32);

    // Quote Tree (depth 4)
    let mut quote_zero = U256::from_u32(env, 0);
    for level in 0..QUOTE_TREE_DEPTH {
        set_p(env, &DataKey::QuoteZero(level), &quote_zero);
        set_p(env, &DataKey::QuoteFilledSubtree(level), &quote_zero);
        quote_zero = poseidon.hash2(&quote_zero, &quote_zero)?;
    }
    set_p(env, &DataKey::QuoteRoot, &quote_zero);
    set_p(env, &DataKey::QuoteNextIndex, &0u32);
    set_p(env, &DataKey::QuoteRootHistoryIdx, &0u32);
    set_p(env, &DataKey::QuoteRootHistory(0), &quote_zero);
    set_p(env, &DataKey::KnownQuoteRoot(quote_zero.clone()), &true);

    // Balance Tree (depth 8)
    let mut bal_zero = U256::from_u32(env, 0);
    for level in 0..BAL_TREE_DEPTH {
        set_p(env, &DataKey::BalZero(level), &bal_zero);
        set_p(env, &DataKey::BalFilledSubtree(level), &bal_zero);
        bal_zero = poseidon.hash2(&bal_zero, &bal_zero)?;
    }
    set_p(env, &DataKey::BalRoot, &bal_zero);
    set_p(env, &DataKey::BalNextIndex, &0u32);
    set_p(env, &DataKey::BalRootHistoryIdx, &0u32);
    set_p(env, &DataKey::BalRootHistory(0), &bal_zero);
    set_p(env, &DataKey::KnownBalRoot(bal_zero.clone()), &true);

    Ok((asp_zero, quote_zero, bal_zero))
}

/// Insert a leaf into the Depth-4 ASP Merkle tree and return (leaf_index, new_root).
pub fn insert_asp_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let store = env.storage().persistent();
    let next_index: u32 = store
        .get(&DataKey::AspNextIndex)
        .ok_or(VeilError::NotInitialized)?;
    if next_index >= ASP_TREE_CAPACITY {
        return Err(VeilError::AspTreeFull);
    }

    let mut current_index = next_index;
    let mut current_hash = leaf;

    for level in 0..ASP_TREE_DEPTH {
        let (left, right) = if current_index.is_multiple_of(2) {
            set_p(env, &DataKey::AspFilledSubtree(level), &current_hash);
            let zero: U256 = store
                .get(&DataKey::AspZero(level))
                .ok_or(VeilError::NotInitialized)?;
            (current_hash, zero)
        } else {
            let filled: U256 = store
                .get(&DataKey::AspFilledSubtree(level))
                .ok_or(VeilError::NotInitialized)?;
            (filled, current_hash)
        };
        current_hash = poseidon.hash2(&left, &right)?;
        current_index /= 2;
    }

    set_p(env, &DataKey::AspRoot, &current_hash);
    set_p(env, &DataKey::AspNextIndex, &(next_index + 1));
    Ok((next_index, current_hash))
}

/// Insert a bound quote commitment into the Depth-4 Unlinkable Quote Tree and update the
/// 16-root historical ring buffer so settlements never expose which two desks matched.
pub fn insert_quote_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let store = env.storage().persistent();
    let next_index: u32 = store
        .get(&DataKey::QuoteNextIndex)
        .ok_or(VeilError::NotInitialized)?;
    if next_index >= QUOTE_TREE_CAPACITY {
        return Err(VeilError::QuoteTreeFull);
    }

    let mut current_index = next_index;
    let mut current_hash = leaf;

    for level in 0..QUOTE_TREE_DEPTH {
        let (left, right) = if current_index.is_multiple_of(2) {
            set_p(env, &DataKey::QuoteFilledSubtree(level), &current_hash);
            let zero: U256 = store
                .get(&DataKey::QuoteZero(level))
                .ok_or(VeilError::NotInitialized)?;
            (current_hash, zero)
        } else {
            let filled: U256 = store
                .get(&DataKey::QuoteFilledSubtree(level))
                .ok_or(VeilError::NotInitialized)?;
            (filled, current_hash)
        };
        current_hash = poseidon.hash2(&left, &right)?;
        current_index /= 2;
    }

    set_p(env, &DataKey::QuoteRoot, &current_hash);
    set_p(env, &DataKey::QuoteNextIndex, &(next_index + 1));

    let prev_hist_idx: u32 = store.get(&DataKey::QuoteRootHistoryIdx).unwrap_or(0);
    let next_hist_idx = (prev_hist_idx + 1) % QUOTE_ROOT_HISTORY_SIZE;
    if let Some(evicted) = store.get::<DataKey, U256>(&DataKey::QuoteRootHistory(next_hist_idx)) {
        if evicted != current_hash {
            store.remove(&DataKey::KnownQuoteRoot(evicted));
        }
    }
    set_p(
        env,
        &DataKey::QuoteRootHistory(next_hist_idx),
        &current_hash,
    );
    set_p(env, &DataKey::QuoteRootHistoryIdx, &next_hist_idx);
    set_p(env, &DataKey::KnownQuoteRoot(current_hash.clone()), &true);

    Ok((next_index, current_hash))
}

/// Insert a leaf into the Depth-8 Shielded Balance Merkle tree and update the 32-root ring buffer.
pub fn insert_bal_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let store = env.storage().persistent();
    let next_index: u32 = store
        .get(&DataKey::BalNextIndex)
        .ok_or(VeilError::NotInitialized)?;
    if next_index >= BAL_TREE_CAPACITY {
        return Err(VeilError::BalTreeFull);
    }

    let mut current_index = next_index;
    let mut current_hash = leaf;

    for level in 0..BAL_TREE_DEPTH {
        let (left, right) = if current_index.is_multiple_of(2) {
            set_p(env, &DataKey::BalFilledSubtree(level), &current_hash);
            let zero: U256 = store
                .get(&DataKey::BalZero(level))
                .ok_or(VeilError::NotInitialized)?;
            (current_hash, zero)
        } else {
            let filled: U256 = store
                .get(&DataKey::BalFilledSubtree(level))
                .ok_or(VeilError::NotInitialized)?;
            (filled, current_hash)
        };
        current_hash = poseidon.hash2(&left, &right)?;
        current_index /= 2;
    }

    set_p(env, &DataKey::BalRoot, &current_hash);
    set_p(env, &DataKey::BalNextIndex, &(next_index + 1));

    let prev_hist_idx: u32 = store.get(&DataKey::BalRootHistoryIdx).unwrap_or(0);
    let next_hist_idx = (prev_hist_idx + 1) % BAL_ROOT_HISTORY_SIZE;
    if let Some(evicted_root) = store.get::<DataKey, U256>(&DataKey::BalRootHistory(next_hist_idx))
    {
        if evicted_root != current_hash {
            store.remove(&DataKey::KnownBalRoot(evicted_root));
        }
    }
    set_p(env, &DataKey::BalRootHistory(next_hist_idx), &current_hash);
    set_p(env, &DataKey::BalRootHistoryIdx, &next_hist_idx);
    set_p(env, &DataKey::KnownBalRoot(current_hash.clone()), &true);

    Ok((next_index, current_hash))
}

pub fn compute_bal_root_from_path(
    poseidon: &PoseidonEngine,
    leaf: U256,
    merkle_path: &Vec<U256>,
    path_indices: &Vec<u32>,
) -> Result<U256, VeilError> {
    if merkle_path.len() != BAL_TREE_DEPTH || path_indices.len() != BAL_TREE_DEPTH {
        return Err(VeilError::InvalidMerklePath);
    }

    let mut cur = leaf;
    for i in 0..BAL_TREE_DEPTH {
        let sibling = merkle_path.get(i).ok_or(VeilError::InvalidMerklePath)?;
        let idx = path_indices.get(i).ok_or(VeilError::InvalidMerklePath)?;
        let (left, right) = match idx {
            0 => (cur, sibling),
            1 => (sibling, cur),
            _ => return Err(VeilError::InvalidMerklePath),
        };
        cur = poseidon.hash2(&left, &right)?;
    }

    Ok(cur)
}
