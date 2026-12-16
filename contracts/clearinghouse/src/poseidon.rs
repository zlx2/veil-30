//! Reusable CAP-75 Poseidon(2) hashing engine over BN254 (`t=3, d=5, Rf=8, Rp=57`).
//! Pre-builds MDS & round-constant vectors once per invocation to minimize Soroban CPU cost.

use crate::poseidon_t3::{
    POSEIDON_T3_MDS, POSEIDON_T3_RC, POSEIDON_T3_ROUNDS_F, POSEIDON_T3_ROUNDS_P,
};
use crate::types::VeilError;
use soroban_sdk::{symbol_short, vec, Bytes, BytesN, Env, Vec, U256};

const BN254_FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn bn254_fr_modulus(env: &Env) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_array(env, &BN254_FR_MODULUS_BE))
}

pub fn ensure_in_fr(env: &Env, val: &U256) -> Result<(), VeilError> {
    if *val >= bn254_fr_modulus(env) {
        return Err(VeilError::FieldElementOverflow);
    }
    Ok(())
}

pub fn pk_hash_from_ml_dsa_pk(env: &Env, ml_dsa_pk: &BytesN<1952>) -> U256 {
    let digest = env.crypto().sha256(&Bytes::from(ml_dsa_pk.clone()));
    let arr = digest.to_array();
    let mut be = [0u8; 32];
    be[1..32].copy_from_slice(&arr[1..32]);
    U256::from_be_bytes(env, &Bytes::from_array(env, &be))
}

pub struct PoseidonEngine {
    env: Env,
    modulus: U256,
    mds: Vec<Vec<U256>>,
    rc: Vec<Vec<U256>>,
}

impl PoseidonEngine {
    pub fn new(env: &Env) -> Self {
        let mut mds = Vec::new(env);
        for row in POSEIDON_T3_MDS.iter() {
            let mut r = Vec::new(env);
            for elem in row.iter() {
                r.push_back(U256::from_be_bytes(env, &Bytes::from_array(env, elem)));
            }
            mds.push_back(r);
        }

        let mut rc = Vec::new(env);
        for row in POSEIDON_T3_RC.iter() {
            let mut r = Vec::new(env);
            for elem in row.iter() {
                r.push_back(U256::from_be_bytes(env, &Bytes::from_array(env, elem)));
            }
            rc.push_back(r);
        }

        Self {
            env: env.clone(),
            modulus: bn254_fr_modulus(env),
            mds,
            rc,
        }
    }

    pub fn hash2(&self, left: &U256, right: &U256) -> Result<U256, VeilError> {
        if *left >= self.modulus || *right >= self.modulus {
            return Err(VeilError::FieldElementOverflow);
        }
        let input = vec![
            &self.env,
            U256::from_u32(&self.env, 0),
            left.clone(),
            right.clone(),
        ];
        let state = self.env.crypto_hazmat().poseidon_permutation(
            &input,
            symbol_short!("BN254"),
            3,
            5,
            POSEIDON_T3_ROUNDS_F,
            POSEIDON_T3_ROUNDS_P,
            &self.mds,
            &self.rc,
        );
        Ok(state.get(0).unwrap())
    }

    /// ASP leaf: H2(desk_id, pk_hash)
    pub fn asp_leaf(&self, desk_id: u64, pk_hash: &U256) -> Result<U256, VeilError> {
        let d = U256::from_u128(&self.env, desk_id as u128);
        self.hash2(&d, pk_hash)
    }

    /// Hiding salt commitment: H2(note_secret, note_nonce)
    pub fn salt_commitment(
        &self,
        note_secret: &U256,
        note_nonce: &U256,
    ) -> Result<U256, VeilError> {
        self.hash2(note_secret, note_nonce)
    }

    /// Ownership- and epoch-bound quote commitment:
    /// H2(H2(desk_id, epoch_id), quote_body_comm)
    pub fn bound_quote_comm(
        &self,
        desk_id: u64,
        epoch_id: u64,
        quote_body_comm: &U256,
    ) -> Result<U256, VeilError> {
        let d = U256::from_u128(&self.env, desk_id as u128);
        let e = U256::from_u128(&self.env, epoch_id as u128);
        let tag = self.hash2(&d, &e)?;
        self.hash2(&tag, quote_body_comm)
    }

    /// Quote nullifier: H2(bound_quote_comm, cancel_secret)
    pub fn quote_nullifier(
        &self,
        bound_quote_comm: &U256,
        cancel_secret: &U256,
    ) -> Result<U256, VeilError> {
        self.hash2(bound_quote_comm, cancel_secret)
    }

    /// Shielded note commitment: H2(H2(desk_id, quote_bal), H2(base_bal, salt_comm))
    pub fn note_commitment(
        &self,
        desk_id: u64,
        quote_bal: u64,
        base_bal: u64,
        salt_comm: &U256,
    ) -> Result<U256, VeilError> {
        let d = U256::from_u128(&self.env, desk_id as u128);
        let q = U256::from_u128(&self.env, quote_bal as u128);
        let b = U256::from_u128(&self.env, base_bal as u128);
        let h_left = self.hash2(&d, &q)?;
        let h_right = self.hash2(&b, salt_comm)?;
        self.hash2(&h_left, &h_right)
    }

    /// Unlinkable note-bound spending nullifier: H2(H2(desk_id, note_secret), note_commitment)
    /// Computed ONLY inside DarkRFQSettle.circom and withdraw_margin (NEVER during deposit_margin).
    pub fn note_nullifier(
        &self,
        desk_id: u64,
        note_secret: &U256,
        note_commitment: &U256,
    ) -> Result<U256, VeilError> {
        let d = U256::from_u128(&self.env, desk_id as u128);
        let inner = self.hash2(&d, note_secret)?;
        self.hash2(&inner, note_commitment)
    }
}
