#![no_std]

mod poseidon_t3;

use poseidon_t3::{POSEIDON_T3_MDS, POSEIDON_T3_RC, POSEIDON_T3_ROUNDS_F, POSEIDON_T3_ROUNDS_P};
use soroban_sdk::crypto::bn254::{Bn254Fr, Bn254G1Affine, Bn254G2Affine};
use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, symbol_short, token, vec,
    Address, Bytes, BytesN, Env, MuxedAddress, String, Symbol, Vec, U256,
};

// BN254 scalar field modulus r (big-endian)
// r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
const BN254_FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GateError {
    InvalidVkLength = 1,
    InvalidGroth16Proof = 2,
    FieldElementOverflow = 3,
    InvalidMuxedTarget = 4,
    MissingMuxedId = 5,
    InvalidAmount = 6,
    InvalidOraclePrice = 7,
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

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriceData {
    pub package_timestamp: u64,
    pub price: U256,
    pub write_timestamp: u64,
}

#[contractclient(name = "RedStoneClient")]
pub trait RedStoneOracleInterface {
    fn read_price_data_for_feed(env: Env, feed_id: String) -> PriceData;
}

#[contracttype]
#[derive(Clone)]
pub enum ProbeKey {
    DeskTotal(u64),
}

fn bn254_fr_modulus(env: &Env) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_array(env, &BN254_FR_MODULUS_BE))
}

fn u256_from_be(env: &Env, bytes: &[u8; 32]) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_array(env, bytes))
}

fn build_poseidon_t3_params(env: &Env) -> (Vec<Vec<U256>>, Vec<Vec<U256>>) {
    let mut mds = Vec::new(env);
    for row in POSEIDON_T3_MDS.iter() {
        let mut r = Vec::new(env);
        for elem in row.iter() {
            r.push_back(u256_from_be(env, elem));
        }
        mds.push_back(r);
    }

    let mut rc = Vec::new(env);
    for row in POSEIDON_T3_RC.iter() {
        let mut r = Vec::new(env);
        for elem in row.iter() {
            r.push_back(u256_from_be(env, elem));
        }
        rc.push_back(r);
    }

    (mds, rc)
}

#[contract]
pub struct GateProbeContract;

#[contractimpl]
impl GateProbeContract {
    /// Gate 1: Protocol 30 liveness probe
    pub fn ping(env: Env) -> (Symbol, u32, u64) {
        (
            symbol_short!("VEIL30"),
            env.ledger().sequence(),
            env.ledger().timestamp(),
        )
    }

    /// Gate 2: Native BN254 Groth16 verification using g1_msm + pairing_check
    pub fn verify_groth16(
        env: Env,
        vk: Groth16Vk,
        proof: Groth16Proof,
        pub_inputs: Vec<Bn254Fr>,
    ) -> Result<bool, GateError> {
        if vk.ic.len() != pub_inputs.len() + 1 {
            return Err(GateError::InvalidVkLength);
        }

        let bn254 = env.crypto().bn254();
        let mut vk_x = vk.ic.get(0).ok_or(GateError::InvalidVkLength)?;

        if !pub_inputs.is_empty() {
            let mut bases = Vec::new(&env);
            for i in 1..vk.ic.len() {
                bases.push_back(vk.ic.get(i).ok_or(GateError::InvalidVkLength)?);
            }
            let lin_comb = bn254.g1_msm(bases, pub_inputs);
            vk_x = bn254.g1_add(&vk_x, &lin_comb);
        }

        // Standard Groth16 verification equation:
        // e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
        let vp1 = vec![&env, -proof.a, vk.alpha, vk_x, proof.c];
        let vp2 = vec![&env, proof.b, vk.beta, vk.gamma, vk.delta];

        if !bn254.pairing_check(vp1, vp2) {
            return Err(GateError::InvalidGroth16Proof);
        }
        Ok(true)
    }

    /// Gate 3a: Native CAP-75 Poseidon(2) over BN254 matching circomlib / circomlibjs
    pub fn poseidon_hash2(env: Env, left: U256, right: U256) -> Result<U256, GateError> {
        let modulus = bn254_fr_modulus(&env);
        if left >= modulus || right >= modulus {
            return Err(GateError::FieldElementOverflow);
        }

        let (mds, rc) = build_poseidon_t3_params(&env);
        let input = vec![&env, U256::from_u32(&env, 0), left, right];
        let state = env.crypto_hazmat().poseidon_permutation(
            &input,
            symbol_short!("BN254"),
            3,
            5,
            POSEIDON_T3_ROUNDS_F,
            POSEIDON_T3_ROUNDS_P,
            &mds,
            &rc,
        );
        Ok(state.get(0).unwrap())
    }

    /// Gate 3b: Native CAP-87 NIST FIPS-204 ML-DSA-65 verification
    pub fn verify_ml_dsa_65(
        env: Env,
        pk: BytesN<1952>,
        msg: Bytes,
        sig: BytesN<3309>,
        ctx: Bytes,
    ) -> bool {
        env.crypto().ml_dsa_65_verify(&pk, &msg, &sig, &ctx);
        true
    }

    /// Gate 4a: CAP-84 W... MuxedAddress deposit via SAC transfer, keying storage ONLY by u64 desk_id
    pub fn deposit_muxed(
        env: Env,
        token: Address,
        from: Address,
        desk_muxed: MuxedAddress,
        amount: i128,
    ) -> Result<(u64, i128), GateError> {
        if amount <= 0 {
            return Err(GateError::InvalidAmount);
        }
        if desk_muxed.address() != env.current_contract_address() {
            return Err(GateError::InvalidMuxedTarget);
        }
        let desk_id = desk_muxed.id().ok_or(GateError::MissingMuxedId)?;

        from.require_auth();
        let token_client = token::TokenClient::new(&env, &token);
        token_client.transfer(&from, &desk_muxed, &amount);

        let key = ProbeKey::DeskTotal(desk_id);
        let prev: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let next = prev + amount;
        env.storage().persistent().set(&key, &next);

        Ok((desk_id, next))
    }

    /// Gate 4b: Cross-contract read from live RedStone Testnet price feed
    pub fn read_redstone_price(
        env: Env,
        oracle: Address,
        feed_id: String,
    ) -> Result<PriceData, GateError> {
        let client = RedStoneClient::new(&env, &oracle);
        let data = client.read_price_data_for_feed(&feed_id);
        if data.price == U256::from_u32(&env, 0) {
            return Err(GateError::InvalidOraclePrice);
        }
        Ok(data)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, MuxedAddress as _};

    #[test]
    fn test_ping() {
        let env = Env::default();
        let contract_id = env.register(GateProbeContract, ());
        let client = GateProbeContractClient::new(&env, &contract_id);
        let (tag, _seq, _ts) = client.ping();
        assert_eq!(tag, symbol_short!("VEIL30"));
    }

    #[test]
    fn test_poseidon_deterministic_and_range_check() {
        let env = Env::default();
        let contract_id = env.register(GateProbeContract, ());
        let client = GateProbeContractClient::new(&env, &contract_id);
        let h1 = client.poseidon_hash2(&U256::from_u32(&env, 1), &U256::from_u32(&env, 2));
        let h2 = client.poseidon_hash2(&U256::from_u32(&env, 1), &U256::from_u32(&env, 2));
        assert_eq!(h1, h2);
        // Reject >= BN254 Fr modulus
        let modulus = bn254_fr_modulus(&env);
        let res = client.try_poseidon_hash2(&modulus, &U256::from_u32(&env, 1));
        assert_eq!(res, Err(Ok(GateError::FieldElementOverflow)));
    }

    #[test]
    fn test_deposit_muxed_sac() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let depositor = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin);
        let sac_admin = token::StellarAssetClient::new(&env, &sac.address());
        sac_admin.mint(&depositor, &10_000_000);

        let contract_id = env.register(GateProbeContract, ());
        let client = GateProbeContractClient::new(&env, &contract_id);

        let muxed = MuxedAddress::new(contract_id.clone(), 42u64);
        let (desk_id, total) = client.deposit_muxed(&sac.address(), &depositor, &muxed, &2_500_000);
        assert_eq!(desk_id, 42);
        assert_eq!(total, 2_500_000);
    }
}
