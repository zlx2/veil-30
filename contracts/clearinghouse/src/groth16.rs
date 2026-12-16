//! Native BN254 Groth16 verifier built on Soroban Protocol 25/26 elliptic-curve host functions.
//! Uses `bn254.g1_msm` for the 12-input linear combination and a single 4-pairing `pairing_check`.

use crate::types::{Groth16Proof, Groth16Vk, VeilError, EXPECTED_PUBLIC_INPUTS};
use soroban_sdk::crypto::bn254::{Bn254Fr, Bn254G1Affine, Bn254G2Affine};
use soroban_sdk::{vec, BytesN, Env, Vec};

fn is_zero_g1(env: &Env, pt: &Bn254G1Affine) -> bool {
    pt.to_bytes() == BytesN::from_array(env, &[0u8; 64])
}

fn is_zero_g2(env: &Env, pt: &Bn254G2Affine) -> bool {
    pt.to_bytes() == BytesN::from_array(env, &[0u8; 128])
}

/// Validates a Groth16 verification key at deployment time:
/// - Exact IC length (`EXPECTED_PUBLIC_INPUTS + 1 = 13`)
/// - All G1 points (`alpha`, `ic[0..12]`) lie on BN254 and are non-identity (non-zero)
/// - All G2 points (`beta`, `gamma`, `delta`) are non-identity (non-zero)
pub fn validate_vk_points(env: &Env, vk: &Groth16Vk) -> Result<(), VeilError> {
    if vk.ic.len() != EXPECTED_PUBLIC_INPUTS + 1 {
        return Err(VeilError::InvalidVkLength);
    }

    let bn254 = env.crypto().bn254();
    if is_zero_g1(env, &vk.alpha) || !bn254.g1_is_on_curve(&vk.alpha) {
        return Err(VeilError::InvalidConfig);
    }
    if is_zero_g2(env, &vk.beta) || is_zero_g2(env, &vk.gamma) || is_zero_g2(env, &vk.delta) {
        return Err(VeilError::InvalidConfig);
    }
    for pt in vk.ic.iter() {
        if is_zero_g1(env, &pt) || !bn254.g1_is_on_curve(&pt) {
            return Err(VeilError::InvalidConfig);
        }
    }
    Ok(())
}

/// Native BN254 Groth16 verification using Protocol 25/26 host functions:
///   vk_x = ic[0] + g1_msm(ic[1..], pub_inputs)
///   pairing_check([-A, alpha, vk_x, C], [B, beta, gamma, delta]) == true
pub fn verify_groth16_proof(
    env: &Env,
    vk: &Groth16Vk,
    proof: &Groth16Proof,
    pub_inputs: &Vec<Bn254Fr>,
) -> Result<(), VeilError> {
    if pub_inputs.len() != EXPECTED_PUBLIC_INPUTS || vk.ic.len() != EXPECTED_PUBLIC_INPUTS + 1 {
        return Err(VeilError::InvalidVkLength);
    }

    let bn254 = env.crypto().bn254();
    let ic0 = vk.ic.get(0).ok_or(VeilError::InvalidVkLength)?;

    let mut bases = Vec::new(env);
    for i in 1..vk.ic.len() {
        bases.push_back(vk.ic.get(i).ok_or(VeilError::InvalidVkLength)?);
    }

    let lin_comb = bn254.g1_msm(bases, pub_inputs.clone());
    let vk_x = bn254.g1_add(&ic0, &lin_comb);

    let vp1 = vec![
        env,
        -proof.a.clone(),
        vk.alpha.clone(),
        vk_x,
        proof.c.clone(),
    ];
    let vp2 = vec![
        env,
        proof.b.clone(),
        vk.beta.clone(),
        vk.gamma.clone(),
        vk.delta.clone(),
    ];

    if !bn254.pairing_check(vp1, vp2) {
        return Err(VeilError::InvalidGroth16Proof);
    }
    Ok(())
}
