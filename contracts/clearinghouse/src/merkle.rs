//! On-chain CAP-75 Poseidon Merkle trees for VEIL-30 v3:
//! - Updatable Depth-10 ASP Whitelist Tree (1,024 desks, sparse Persistent nodes, 8-root Instance history,
//!   immediate revocation invalidating all prior ASP roots)
//! - Per-Epoch Depth-6 Unlinkable Quote Trees (64 sealed quotes per epoch, 16-root per-epoch history)
//! - Incremental Depth-10 Shielded Balance Tree (1,024 notes, Instance-resident subtrees, 32-root history)

use crate::poseidon::PoseidonEngine;
use crate::types::{
    DataKey, VeilError, ASP_ROOT_HISTORY_SIZE, ASP_TREE_CAPACITY, ASP_TREE_DEPTH,
    BAL_ROOT_HISTORY_SIZE, BAL_TREE_CAPACITY, BAL_TREE_DEPTH, QUOTE_ROOT_HISTORY_SIZE,
    QUOTE_TREE_CAPACITY, QUOTE_TREE_DEPTH, TTL_BUMP, TTL_THRESHOLD,
};
use soroban_sdk::{Env, Vec, U256};

fn set_p<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(env: &Env, key: &DataKey, val: &V) {
    let store = env.storage().persistent();
    store.set(key, val);
    store.extend_ttl(key, TTL_THRESHOLD, TTL_BUMP);
}

/// Initialize all three CAP-75 Poseidon Merkle trees at deployment time (`__constructor`).
/// Stores all global singleton tree metadata in Instance storage so `extend_instance` keeps them live.
pub fn init_trees(env: &Env, poseidon: &PoseidonEngine) -> Result<(U256, U256, U256), VeilError> {
    let inst = env.storage().instance();

    // 1. Updatable ASP Tree (Depth 10, 1,024 institutional desks)
    let mut asp_zero = U256::from_u32(env, 0);
    for level in 0..ASP_TREE_DEPTH {
        inst.set(&DataKey::AspZero(level), &asp_zero);
        asp_zero = poseidon.hash2(&asp_zero, &asp_zero)?;
    }
    inst.set(&DataKey::AspRoot, &asp_zero);
    inst.set(&DataKey::AspNextIndex, &0u32);
    inst.set(&DataKey::AspRootHistoryIdx, &0u32);
    inst.set(&DataKey::AspRootHistory(0), &asp_zero);

    // 2. Shared Quote Tree Zero-Hashes (Depth 6, 64 quotes per epoch)
    let mut quote_zero = U256::from_u32(env, 0);
    for level in 0..QUOTE_TREE_DEPTH {
        inst.set(&DataKey::QuoteZero(level), &quote_zero);
        quote_zero = poseidon.hash2(&quote_zero, &quote_zero)?;
    }
    inst.set(&DataKey::QuoteEmptyRoot, &quote_zero);

    // 3. Shielded Balance Tree (Depth 10, 1,024 shielded notes)
    let mut bal_zero = U256::from_u32(env, 0);
    for level in 0..BAL_TREE_DEPTH {
        inst.set(&DataKey::BalZero(level), &bal_zero);
        inst.set(&DataKey::BalFilledSubtree(level), &bal_zero);
        bal_zero = poseidon.hash2(&bal_zero, &bal_zero)?;
    }
    inst.set(&DataKey::BalRoot, &bal_zero);
    inst.set(&DataKey::BalNextIndex, &0u32);
    inst.set(&DataKey::BalRootHistoryIdx, &0u32);
    set_p(env, &DataKey::BalRootHistory(0), &bal_zero);
    set_p(env, &DataKey::KnownBalRoot(bal_zero.clone()), &true);

    Ok((asp_zero, quote_zero, bal_zero))
}

/// Updates an arbitrary leaf at `leaf_index` in the Depth-10 sparse ASP tree in O(depth) = 10 hashes.
fn update_asp_node_path(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf_index: u32,
    new_leaf: U256,
) -> Result<U256, VeilError> {
    let inst = env.storage().instance();
    let pstore = env.storage().persistent();

    let mut cur_idx = leaf_index;
    let mut cur_hash = new_leaf;
    set_p(env, &DataKey::AspNode(0, cur_idx), &cur_hash);

    for level in 0..ASP_TREE_DEPTH {
        let sibling_idx = cur_idx ^ 1;
        let sib_key = DataKey::AspNode(level, sibling_idx);
        let sibling: U256 = if let Some(existing) = pstore.get::<DataKey, U256>(&sib_key) {
            pstore.extend_ttl(&sib_key, TTL_THRESHOLD, TTL_BUMP);
            existing
        } else {
            inst.get(&DataKey::AspZero(level))
                .ok_or(VeilError::NotInitialized)?
        };

        let (left, right) = if cur_idx.is_multiple_of(2) {
            (cur_hash, sibling)
        } else {
            (sibling, cur_hash)
        };
        cur_hash = poseidon.hash2(&left, &right)?;
        cur_idx /= 2;

        if level + 1 < ASP_TREE_DEPTH {
            set_p(env, &DataKey::AspNode(level + 1, cur_idx), &cur_hash);
        }
    }

    Ok(cur_hash)
}

/// Insert a new institutional desk leaf into the Depth-10 updatable ASP Merkle tree.
/// Appends the resulting root to the 8-slot Instance ASP root history so concurrent settlements
/// do not abort while a new desk is onboarded.
pub fn insert_asp_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let inst = env.storage().instance();
    let next_index: u32 = inst
        .get(&DataKey::AspNextIndex)
        .ok_or(VeilError::NotInitialized)?;
    if next_index >= ASP_TREE_CAPACITY {
        return Err(VeilError::AspTreeFull);
    }

    let new_root = update_asp_node_path(env, poseidon, next_index, leaf)?;
    let prev_hist_idx: u32 = inst.get(&DataKey::AspRootHistoryIdx).unwrap_or(0);
    let next_hist_idx = (prev_hist_idx + 1) % ASP_ROOT_HISTORY_SIZE;

    inst.set(&DataKey::AspRoot, &new_root);
    inst.set(&DataKey::AspNextIndex, &(next_index + 1));
    inst.set(&DataKey::AspRootHistoryIdx, &next_hist_idx);
    inst.set(&DataKey::AspRootHistory(next_hist_idx), &new_root);

    Ok((next_index, new_root))
}

/// Revokes an institutional desk at `asp_index` by zeroing its leaf and recomputing the Depth-10 root.
/// Immediately clears ALL prior ASP root history so previously committed quotes from the sanctioned
/// desk can no longer settle against any historical ASP root.
pub fn revoke_asp_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    asp_index: u32,
) -> Result<U256, VeilError> {
    let zero_leaf = U256::from_u32(env, 0);
    let new_root = update_asp_node_path(env, poseidon, asp_index, zero_leaf)?;

    let inst = env.storage().instance();
    for slot in 0..ASP_ROOT_HISTORY_SIZE {
        inst.remove(&DataKey::AspRootHistory(slot));
    }
    inst.set(&DataKey::AspRootHistoryIdx, &0u32);
    inst.set(&DataKey::AspRootHistory(0), &new_root);
    inst.set(&DataKey::AspRoot, &new_root);

    Ok(new_root)
}

/// Checks whether `root` exists in the active Instance-stored ASP root history window (max 8 roots).
pub fn is_known_asp_root(env: &Env, root: &U256) -> bool {
    let inst = env.storage().instance();
    for slot in 0..ASP_ROOT_HISTORY_SIZE {
        if let Some(known) = inst.get::<DataKey, U256>(&DataKey::AspRootHistory(slot)) {
            if known == *root {
                return true;
            }
        }
    }
    false
}

/// Initializes a fresh Depth-6 Quote Tree for `epoch_id` using precomputed Instance `QuoteEmptyRoot`
/// (0 Poseidon hashes required on `open_epoch`).
pub fn init_epoch_quote_tree(env: &Env, epoch_id: u64) -> Result<U256, VeilError> {
    let empty_root: U256 = env
        .storage()
        .instance()
        .get(&DataKey::QuoteEmptyRoot)
        .ok_or(VeilError::NotInitialized)?;
    set_p(env, &DataKey::EpochQuoteRoot(epoch_id), &empty_root);
    set_p(env, &DataKey::EpochQuoteNextIndex(epoch_id), &0u32);
    set_p(env, &DataKey::EpochQuoteRootHistoryIdx(epoch_id), &0u32);
    set_p(
        env,
        &DataKey::EpochQuoteRootHistory(epoch_id, 0),
        &empty_root,
    );
    set_p(
        env,
        &DataKey::KnownEpochQuoteRoot(epoch_id, empty_root.clone()),
        &true,
    );
    Ok(empty_root)
}

/// Insert an epoch- & ownership-bound quote commitment into `epoch_id`'s Depth-6 Quote Tree
/// (64 quotes/epoch) and update its 16-root historical ring buffer.
pub fn insert_epoch_quote_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    epoch_id: u64,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let inst = env.storage().instance();
    let pstore = env.storage().persistent();

    let next_index: u32 = pstore
        .get(&DataKey::EpochQuoteNextIndex(epoch_id))
        .ok_or(VeilError::EpochNotOpen)?;
    if next_index >= QUOTE_TREE_CAPACITY {
        return Err(VeilError::QuoteTreeFull);
    }

    let mut current_index = next_index;
    let mut current_hash = leaf;

    for level in 0..QUOTE_TREE_DEPTH {
        let (left, right) = if current_index.is_multiple_of(2) {
            set_p(
                env,
                &DataKey::EpochQuoteFilledSubtree(epoch_id, level),
                &current_hash,
            );
            let zero: U256 = inst
                .get(&DataKey::QuoteZero(level))
                .ok_or(VeilError::NotInitialized)?;
            (current_hash, zero)
        } else {
            let sub_key = DataKey::EpochQuoteFilledSubtree(epoch_id, level);
            let filled: U256 = pstore.get(&sub_key).ok_or(VeilError::EpochNotOpen)?;
            pstore.extend_ttl(&sub_key, TTL_THRESHOLD, TTL_BUMP);
            (filled, current_hash)
        };
        current_hash = poseidon.hash2(&left, &right)?;
        current_index /= 2;
    }

    set_p(env, &DataKey::EpochQuoteRoot(epoch_id), &current_hash);
    set_p(
        env,
        &DataKey::EpochQuoteNextIndex(epoch_id),
        &(next_index + 1),
    );

    let prev_hist_idx: u32 = pstore
        .get(&DataKey::EpochQuoteRootHistoryIdx(epoch_id))
        .unwrap_or(0);
    let next_hist_idx = (prev_hist_idx + 1) % QUOTE_ROOT_HISTORY_SIZE;
    if let Some(evicted) =
        pstore.get::<DataKey, U256>(&DataKey::EpochQuoteRootHistory(epoch_id, next_hist_idx))
    {
        if evicted != current_hash {
            pstore.remove(&DataKey::KnownEpochQuoteRoot(epoch_id, evicted));
        }
    }
    set_p(
        env,
        &DataKey::EpochQuoteRootHistory(epoch_id, next_hist_idx),
        &current_hash,
    );
    set_p(
        env,
        &DataKey::EpochQuoteRootHistoryIdx(epoch_id),
        &next_hist_idx,
    );
    set_p(
        env,
        &DataKey::KnownEpochQuoteRoot(epoch_id, current_hash.clone()),
        &true,
    );

    Ok((next_index, current_hash))
}

/// Insert a leaf into the Depth-10 Shielded Balance Merkle tree (1,024 notes) using Instance-resident
/// filled subtrees and zero-hashes, and update the 32-root Persistent historical ring buffer.
pub fn insert_bal_leaf(
    env: &Env,
    poseidon: &PoseidonEngine,
    leaf: U256,
) -> Result<(u32, U256), VeilError> {
    let inst = env.storage().instance();
    let pstore = env.storage().persistent();

    let next_index: u32 = inst
        .get(&DataKey::BalNextIndex)
        .ok_or(VeilError::NotInitialized)?;
    if next_index >= BAL_TREE_CAPACITY {
        return Err(VeilError::BalTreeFull);
    }

    let mut current_index = next_index;
    let mut current_hash = leaf;

    for level in 0..BAL_TREE_DEPTH {
        let (left, right) = if current_index.is_multiple_of(2) {
            inst.set(&DataKey::BalFilledSubtree(level), &current_hash);
            let zero: U256 = inst
                .get(&DataKey::BalZero(level))
                .ok_or(VeilError::NotInitialized)?;
            (current_hash, zero)
        } else {
            let filled: U256 = inst
                .get(&DataKey::BalFilledSubtree(level))
                .ok_or(VeilError::NotInitialized)?;
            (filled, current_hash)
        };
        current_hash = poseidon.hash2(&left, &right)?;
        current_index /= 2;
    }

    inst.set(&DataKey::BalRoot, &current_hash);
    inst.set(&DataKey::BalNextIndex, &(next_index + 1));

    let prev_hist_idx: u32 = inst.get(&DataKey::BalRootHistoryIdx).unwrap_or(0);
    let next_hist_idx = (prev_hist_idx + 1) % BAL_ROOT_HISTORY_SIZE;
    if let Some(evicted_root) = pstore.get::<DataKey, U256>(&DataKey::BalRootHistory(next_hist_idx))
    {
        if evicted_root != current_hash {
            pstore.remove(&DataKey::KnownBalRoot(evicted_root));
        }
    }
    set_p(env, &DataKey::BalRootHistory(next_hist_idx), &current_hash);
    inst.set(&DataKey::BalRootHistoryIdx, &next_hist_idx);
    set_p(env, &DataKey::KnownBalRoot(current_hash.clone()), &true);

    Ok((next_index, current_hash))
}

/// Recomputes a Depth-10 Balance Merkle root from a leaf and sibling authentication path.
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
