#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Env, MuxedAddress,
    String,
};

const MAX_FAUCET_MINT: i128 = 100_000_000_000; // 10,000 tUSTB per call (7 decimals)
const TTL_THRESHOLD: u32 = 17_280;
const TTL_BUMP: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TokenError {
    InvalidAmount = 1,
    InsufficientBalance = 2,
    InsufficientAllowance = 3,
    FaucetCapExceeded = 4,
    InvalidExpirationLedger = 5,
}

#[contracttype]
#[derive(Clone)]
pub enum TokenKey {
    Balance(Address),
    Allowance(Address, Address),
    TotalSupply,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowanceValue {
    pub amount: i128,
    pub expiration_ledger: u32,
}

#[contractevent(topics = ["transfer"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferEvent {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub to_muxed_id: Option<u64>,
}

#[contractevent(topics = ["approve"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproveEvent {
    #[topic]
    pub from: Address,
    #[topic]
    pub spender: Address,
    pub amount: i128,
    pub expiration_ledger: u32,
}

#[contractevent(topics = ["burn"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BurnEvent {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent(topics = ["mint"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MintEvent {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

fn read_balance(env: &Env, addr: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&TokenKey::Balance(addr.clone()))
        .unwrap_or(0)
}

fn write_balance(env: &Env, addr: &Address, amount: i128) {
    let key = TokenKey::Balance(addr.clone());
    env.storage().persistent().set(&key, &amount);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
}

fn write_total_supply(env: &Env, supply: i128) {
    let key = TokenKey::TotalSupply;
    env.storage().persistent().set(&key, &supply);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
}

/// Demo Institutional Tokenized U.S. Treasury Bill (`tUSTB`, $1.00 par, 7 decimals)
/// Implements SEP-41 TokenInterface with full CAP-84 `MuxedAddress` (`W...`) & Soroban TTL support.
#[contract]
pub struct DemoTreasuryToken;

#[contractimpl]
impl DemoTreasuryToken {
    pub fn decimals(_env: Env) -> u32 {
        7
    }

    pub fn name(env: Env) -> String {
        String::from_str(&env, "VEIL-30 Demo U.S. Treasury Bill")
    }

    pub fn symbol(env: Env) -> String {
        String::from_str(&env, "tUSTB")
    }

    pub fn total_supply(env: Env) -> i128 {
        env.storage()
            .persistent()
            .get(&TokenKey::TotalSupply)
            .unwrap_or(0)
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        read_balance(&env, &id)
    }

    pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
        let key = TokenKey::Allowance(from, spender);
        match env
            .storage()
            .temporary()
            .get::<TokenKey, AllowanceValue>(&key)
        {
            Some(val) if val.expiration_ledger >= env.ledger().sequence() => val.amount,
            _ => 0,
        }
    }

    pub fn approve(
        env: Env,
        from: Address,
        spender: Address,
        amount: i128,
        expiration_ledger: u32,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        let cur_seq = env.ledger().sequence();
        if amount > 0 && expiration_ledger < cur_seq {
            return Err(TokenError::InvalidExpirationLedger);
        }
        from.require_auth();
        let key = TokenKey::Allowance(from.clone(), spender.clone());
        env.storage().temporary().set(
            &key,
            &AllowanceValue {
                amount,
                expiration_ledger,
            },
        );
        if amount > 0 {
            let live_for = expiration_ledger.saturating_sub(cur_seq).saturating_add(1);
            env.storage()
                .temporary()
                .extend_ttl(&key, live_for, live_for);
        }

        ApproveEvent {
            from,
            spender,
            amount,
            expiration_ledger,
        }
        .publish(&env);
        Ok(())
    }

    pub fn transfer(
        env: Env,
        from: Address,
        to: MuxedAddress,
        amount: i128,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        from.require_auth();

        let to_addr = to.address();
        let to_muxed_id = to.id();

        let from_bal = read_balance(&env, &from);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance);
        }

        write_balance(&env, &from, from_bal - amount);
        let to_bal = read_balance(&env, &to_addr);
        write_balance(&env, &to_addr, to_bal + amount);

        TransferEvent {
            from,
            to: to_addr,
            amount,
            to_muxed_id,
        }
        .publish(&env);

        Ok(())
    }

    pub fn transfer_from(
        env: Env,
        spender: Address,
        from: Address,
        to: Address,
        amount: i128,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        spender.require_auth();

        let allowed = Self::allowance(env.clone(), from.clone(), spender.clone());
        if allowed < amount {
            return Err(TokenError::InsufficientAllowance);
        }
        let from_bal = read_balance(&env, &from);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance);
        }

        let key = TokenKey::Allowance(from.clone(), spender);
        if let Some(mut val) = env
            .storage()
            .temporary()
            .get::<TokenKey, AllowanceValue>(&key)
        {
            val.amount -= amount;
            env.storage().temporary().set(&key, &val);
        }

        write_balance(&env, &from, from_bal - amount);
        let to_bal = read_balance(&env, &to);
        write_balance(&env, &to, to_bal + amount);

        TransferEvent {
            from,
            to,
            amount,
            to_muxed_id: None,
        }
        .publish(&env);

        Ok(())
    }

    pub fn burn(env: Env, from: Address, amount: i128) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        from.require_auth();
        let from_bal = read_balance(&env, &from);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance);
        }
        write_balance(&env, &from, from_bal - amount);
        let supply = Self::total_supply(env.clone());
        write_total_supply(&env, supply - amount);

        BurnEvent { from, amount }.publish(&env);
        Ok(())
    }

    pub fn faucet_mint(env: Env, to: Address, amount: i128) -> Result<(), TokenError> {
        if amount <= 0 {
            return Err(TokenError::InvalidAmount);
        }
        if amount > MAX_FAUCET_MINT {
            return Err(TokenError::FaucetCapExceeded);
        }
        to.require_auth();
        let bal = read_balance(&env, &to);
        write_balance(&env, &to, bal + amount);
        let supply = Self::total_supply(env.clone());
        write_total_supply(&env, supply + amount);

        MintEvent { to, amount }.publish(&env);
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, MuxedAddress as _};

    #[test]
    fn test_faucet_approve_and_muxed_transfer() {
        let env = Env::default();
        env.mock_all_auths();
        let token_id = env.register(DemoTreasuryToken, ());
        let client = DemoTreasuryTokenClient::new(&env, &token_id);

        let desk = Address::generate(&env);
        let vault = Address::generate(&env);
        let spender = Address::generate(&env);
        client.faucet_mint(&desk, &100_0000000);
        assert_eq!(client.balance(&desk), 100_0000000);

        client.approve(
            &desk,
            &spender,
            &50_0000000,
            &(env.ledger().sequence() + 100),
        );
        assert_eq!(client.allowance(&desk, &spender), 50_0000000);

        let muxed = MuxedAddress::new(vault.clone(), 2002u64);
        client.transfer(&desk, &muxed, &25_0000000);
        assert_eq!(client.balance(&desk), 75_0000000);
        assert_eq!(client.balance(&vault), 25_0000000);
    }
}
