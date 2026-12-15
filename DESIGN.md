# VEIL-30 Cryptographic Protocol & Architecture Design (`DESIGN.md`)

## 1. Executive Architecture

`VEIL-30` is an institutional dark Request-For-Quote (RFQ) & tokenized treasury clearinghouse deployed natively on **Stellar Protocol 30 ("Bell")**. It solves three compounding institutional blockers in RWA trading on public blockchains:

1. **Pre-Trade & Post-Trade Information Leakage**: Large treasury OTC blocks leak intent, counterparty identity, trade direction, limit prices, and inventory if settled in plaintext.
2. **Quantum-Harvest ("Harvest Now, Forge Later") Risk**: Multi-year institutional treasury custody requires NIST-standardized post-quantum signatures (**FIPS-204 ML-DSA-65**).
3. **Custody Fragmentation & Oracle Manipulation**: Managing hundreds of isolated L1 desk accounts locks reserves, while unconstrained dark pools invite matchmaker price manipulation.

```mermaid
flowchart LR
    subgraph Client["Zero-Wallet Institutional Terminal (Browser)"]
        PQ["@noble/post-quantum 0.5.4<br/>FIPS-204 ML-DSA-65 (3,309B sig)"]
        ZK["snarkjs WASM<br/>DarkRFQSettle.circom (15,906 constraints)"]
        SDK["@stellar/stellar-sdk 17.5<br/>CAP-84 W... Muxed Codec"]
    end

    subgraph Chain["Stellar Testnet (Protocol 30 Bell)"]
        SAC["XLM SAC & tUSTB SEP-41<br/>CAP-84 Muxed Transfers + TTL"]
        ORA["RedStone Live Oracle<br/>read_price_data_for_feed('XLM')"]
        subgraph VH["Veil30Clearinghouse (40.8 KB WASM, soroban-sdk 30.0.0)"]
            CAP84["CAP-84 W... Vault Entry<br/>u64 desk_id + min_deposit"]
            CAP87["CAP-87 ml_dsa_65_verify<br/>Quote / Cancel / Withdraw"]
            CAP75["CAP-75 poseidon_permutation<br/>ASP (D=4), Quote (D=4), Bal (D=8)"]
            BN254["BN254 g1_msm + pairing_check<br/>12-Input Unlinkable Groth16"]
            CAP88["Atomic __constructor + TTL<br/>+ CAP-88 Safe Epoch Guards"]
        end
    end

    SDK -->|"1. deposit_margin(W...)"| CAP84
    CAP84 -->|"SAC transfer(to: W...)"| SAC
    CAP84 --> CAP75
    PQ -->|"2. commit_quote(body, ml_dsa_sig)"| CAP87
    CAP87 -->|"Insert into Unlinkable Quote Tree"| CAP75
    ZK -->|"3. settle_rfq(proof, 12 pub_inputs)"| BN254
    ORA -->|"Live ±5% Fair Collar (package_ts)"| BN254
    BN254 -->|"Spend 4 Nullifiers + Append 2 Notes"| CAP75
    PQ -->|"4. withdraw_margin(path, ml_dsa_sig)"| CAP87
    CAP87 -->|"Verify Poseidon Path + Release"| SAC
```

---

## 2. Cryptographic Specification (Audit-Hardened v2)

### 2.1 Unified CAP-75 Poseidon(2) Construction
To minimize Soroban WASM bytecode size (`40,807 bytes`) and CPU overhead (`56.36%` live Testnet budget for `settle_rfq`), every on-chain hash uses a **single** `circomlib`-identical BN254 Poseidon parameter set (`t = 3`, `d = 5`, `Rf = 8`, `Rp = 57`, 65 total rounds), with `(mds, rc)` built once per invocation inside `PoseidonEngine` and reused across all tree updates (including single-tx batch desk onboarding via `bootstrap_session`):

- **2-to-1 Hash**: `H2(a, b) = Poseidon(2)([a, b])` with capacity `0` at state index `0` and explicit canonical range validation (`a, b < r`).
- **ML-DSA-65 Public Key Fingerprint**: `pk_hash = uint248_be(SHA-256(ml_dsa_pk)[1..32])`, computed **on-chain** during `register_desk` (strictly `< 2^248 < r`).
- **ASP Compliance Leaf**: `asp_leaf = H2(desk_id, pk_hash)` inserted into an on-chain Depth-4 incremental Merkle tree (16 desks per clearinghouse instance).
- **Unlinkable Bound Quote Tree (Closes Counterparty-Linkage Leakage)**:
  - Off-chain desk computes `quote_body_comm = Poseidon(5)([side, limit_price, size, quote_salt, epoch_id])` and signs it with **ML-DSA-65**.
  - On-chain `commit_quote` verifies `ml_dsa_65_verify`, computes **`bound_quote_comm = H2(desk_id, quote_body_comm)`** on-chain (preventing cross-desk quote impersonation), and inserts `bound_quote_comm` into an on-chain Depth-4 **Quote Merkle Tree** (`QuoteRoot` + 16-root `KnownQuoteRoot` history).
  - During `settle_rfq`, the contract **never receives plaintext `buyer_quote_comm` or `seller_quote_comm`**—only `quote_root`, `buyer_quote_nullifier = H2(bound_quote_comm, quote_salt)`, and `seller_quote_nullifier`. Thus **neither Stellar validators nor Stellar Expert can link a settlement back to which two desks matched or which desk bought vs sold**, making the ASP compliance proof genuinely load-bearing.
- **Shielded Balance Note**: `note = H2(H2(desk_id, quote_bal), H2(base_bal, note_salt))` inserted into an on-chain Depth-8 incremental Merkle tree (256 notes) backed by a **32-root historical ring buffer** (`KnownBalRoot`) to prevent concurrent-deposit race conditions.
- **Note-Bound Nullifier**: `nullifier = H2(H2(desk_id, note_salt), note_commitment)` — binding `note_commitment` eliminates cross-note nullifier collisions even if salts were ever reused.
- **Deterministic Post-Trade Note Salt (Anti-Fund-Bricking)**: Inside `DarkRFQSettle.circom`, `new_note_salt <== H2(old_note_salt, quote_salt)`. Because each desk controls its own `old_note_salt` and `quote_salt`, a buggy or malicious coordinator cannot pick a colliding or unknown `new_note_salt` to lock counterparty funds.

### 2.2 Canonical Domain-Separated ML-DSA-65 Messages (CAP-87)
- **Quote Commitment (`ctx = "VEIL30:QUOTE:V1"`)**:
  `network_id (32B) || contract_strkey_ascii (56B) || epoch_id (8B BE) || desk_id (8B BE) || quote_body_comm (32B BE)`
- **Quote Cancellation (`ctx = "VEIL30:CANCEL:V1"`)**:
  `network_id (32B) || contract_strkey_ascii (56B) || desk_id (8B BE) || quote_nullifier (32B BE)`
- **Post-Quantum Withdrawal (`ctx = "VEIL30:WITHDRAW:V1"`)**:
  `network_id (32B) || contract_strkey_ascii (56B) || to_strkey_ascii (56B) || desk_id (8B BE) || quote_bal (16B BE) || base_bal (16B BE) || note_salt (32B BE)`

### 2.3 `DarkRFQSettle.circom` Circuit Invariants (15,906 Constraints)
1. **64-Bit Field Wrap-Around Defense**: Every balance, size, limit price, execution price, notional, and post-trade balance passes `Num2Bits(64)` and `LessEqThan(64)`, preventing BN254 `Fr` modular wrap-around.
2. **Exact Fixed-Point Clearing Arithmetic (`PRICE_SCALE = 10^7`)**:
   `fill_size * exec_price === notional * 10^7 + notional_rem` with `0 <= notional_rem < 10^7`, `fill_size > 0`, `notional > 0`. Both sides are strictly `< 2^128 << r (~2^254)`.
3. **Anti-Wash-Trading**: `buyer_desk_id !== seller_desk_id`, `buyer_nullifier !== seller_nullifier`, and `buyer_quote_nullifier !== seller_quote_nullifier`.
4. **Unlinkable Quote & Compliance Solvency**: Both desks prove Depth-4 Quote Tree inclusion under `quote_root`, Depth-4 ASP membership under `asp_root`, and Depth-8 balance inclusion under `old_bal_root`, with `notional <= buyer_old_quote_bal` and `fill_size <= seller_old_base_bal`.
5. **Fair Matching & Race-Free Live Oracle Sub-Collar**:
   - Circuit proves `seller_limit_price <= exec_price <= buyer_limit_price` and `proof_min_price <= exec_price <= proof_max_price`.
   - Contract reads live RedStone Testnet price (`read_price_data_for_feed("XLM")`), enforces freshness against `min(package_timestamp, write_timestamp)` (preventing stale oracle packages relayed late), computes live `[live_min, live_max]` (`±5%`), and enforces **`live_min <= proof_min_price <= proof_max_price <= live_max`** on-chain.

### 2.4 Soroban Protocol 30 Hardening
- **Atomic `__constructor`**: Eliminates separate `init()` deployment front-running and verifies `g1_is_on_curve` on `vk.alpha` and every `vk.ic[i]` at deploy time.
- **Anti-DoS `min_deposit_amount`**: Rejects 1-stroop Balance Tree flooding and `BalRootHistory` eviction attacks (`Error #32`).
- **Explicit Storage TTL Lifecycle**: Every `instance()`, `persistent()`, and `temporary()` write across both `Veil30Clearinghouse` and `tUSTB` explicitly calls `extend_ttl`.

---

## 3. Trusted Setup Provenance & Reproducibility

- **Phase 1 Ceremony**: Official Ethereum Foundation Privacy & Scaling Explorations (PSE) **Perpetual Powers of Tau** (`ppot_0080_14.ptau`, 80 independent contributors, $2^{14} = 16,384$ constraint capacity):
  - SHA-256: `3CA1149E9349B22B0EE0649399CFB787677129B7B1189D1899FC0D615D9583DB`
- **Phase 2 Circuit-Specific Setup**: Single-contributor + public random beacon (`snarkjs zkey verify` confirmed `ZKey Ok!`):
  - `verification_key.json` SHA-256: `b3d711bc4fa13063d6ca32c43f50b70c0f05c076a854ff33e72781c200f649a2`
- *Production Mainnet Note*: Before mainnet deployment, Phase 2 would be replaced by a multi-party circuit-specific ceremony over the exact same `DarkRFQSettle.r1cs` and `ppot_0080_14.ptau`.

---

## 4. Honest Security Boundaries & Limitations

1. **Coordinator / Matchmaker Visibility Model**: To compute a clearing price between two crossing sealed quotes, the off-chain RFQ Coordinator (or browser sandbox in the demo) sees both counterparties' plaintext quotes in memory during matching. However, **zero** counterparty identities, trade directions, limit prices, fill sizes, or execution prices ever reach Stellar validators, RPC logs, or Stellar Expert, and the Coordinator **cannot** violate limit prices, manipulate outside the live RedStone collar, settle insolvent balances, forge post-trade salts, or steal funds. Running matching inside a TEE or 2PC MPC removes even Coordinator visibility without changing the Soroban contract.
2. **Outer Stellar Transaction Fee Envelope**: Protocol 30's CAP-87 brings native ML-DSA-65 verification to Soroban contract execution, while Stellar L1 outer fee envelopes remain Ed25519 (paid by a relayer / fee sponsor). All quote commitments, cancellations, and fund withdrawals are 100% guarded by NIST FIPS-204 ML-DSA-65.
3. **Deposit & Withdrawal Boundary Amounts (1-Hop vs Multi-Round Privacy)**: Initial `deposit_margin` and final `withdraw_margin` interact with public L1 SAC/SEP-41 token contracts, and `withdraw_margin` reveals `(desk_id, quote_bal, base_bal, path_indices)` on exit (by design, to avoid requiring a second ZK circuit). Consequently, a single-hop `deposit -> 1 trade -> immediate full withdraw` allows an external analyst to infer the trade's net delta by subtracting exit from entry; full long-term privacy requires multi-round in-tree netting before exit (or adding a dedicated ZK exit proof in a future milestone).
4. **Demo Tokenized Treasury (`tUSTB`) vs Production Assets**: The zero-wallet sandbox pairs Friendbot-funded native Testnet XLM SAC with `tUSTB` (a real SEP-41 + CAP-84 contract with a capped Testnet faucet) to eliminate faucet friction for judges. `Veil30Clearinghouse` is strictly asset-agnostic and supports any SEP-41 / SAC token pair (including Testnet USDC SAC `CBIELTK6…`) with `OraclePriceMode::DirectUsd` or `InverseUsd`.
