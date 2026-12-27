# VEIL-30 Cryptographic Protocol & Architecture Design (`DESIGN.md` — v3 Hardened)

## 1. Executive Architecture

`VEIL-30` is a post-quantum, zero-knowledge institutional Request-For-Quote (RFQ) & tokenized U.S. Treasury clearinghouse deployed natively on **Stellar Protocol 30 ("Bell")**. It resolves three institutional RWA clearing blockers:

1. **Pre-Trade & Post-Trade On-Chain Leakage**: Large treasury OTC blocks leak counterparty identity, direction, limit prices, and lot sizes if settled in plaintext, inviting MEV front-running and dealer adverse selection.
2. **Post-Quantum Custody Risk**: Multi-year institutional treasury custody requires NIST-standardized **FIPS-204 ML-DSA-65** signatures (`CAP-87`).
3. **Custody Fragmentation & Oracle Manipulation**: Managing hundreds of isolated L1 desk accounts locks reserves (`CAP-84 W…/M…` eliminates incremental reserve lockup), while unconstrained dark pools allow matchmaker spread extraction or off-market prints (blocked by circuit-enforced exact midpoint + live RedStone ±5% collar).

```mermaid
flowchart LR
    subgraph Client["Zero-Wallet Institutional Terminal (Browser)"]
        PQ["@noble/post-quantum 0.5.4<br/>FIPS-204 ML-DSA-65 (3,309B sig)"]
        ZK["snarkjs WASM<br/>DarkRFQSettle v3 (22,145 constraints)"]
        SDK["@stellar/stellar-sdk 17.5<br/>CAP-84 W.../M... Muxed Codec"]
    end

    subgraph Chain["Stellar Testnet (Protocol 30 Bell)"]
        SAC["XLM SAC & tUSTB SEP-41<br/>Two-Way CAP-84 + burn_from + TTL"]
        ORA["RedStone Live Oracle<br/>read_price_data_for_feed('XLM')"]
        subgraph VH["Veil30Clearinghouse v3 (48.1 KB WASM, soroban-sdk 30.0.0)"]
            CAP84["CAP-84 W... In / M... Out<br/>Hiding salt_comm + Delta Check"]
            CAP87["CAP-87 ml_dsa_65_verify<br/>Quote / Owner-Bound Cancel / Exit"]
            CAP75["CAP-75 poseidon_permutation<br/>ASP(D=10), EpochQuote(D=6), Bal(D=10)"]
            BN254["BN254 g1_msm + pairing_check<br/>12-Input Groth16 + AES-GCM Memos"]
            TTL["Atomic __constructor + Instance Trees<br/>+ Permissionless extend_ttl()"]
        end
    end

    SDK -->|"1. deposit_margin(W..., salt_comm)"| CAP84
    CAP84 -->|"SAC transfer(to: W...)"| SAC
    CAP84 --> CAP75
    PQ -->|"2. commit_quote(epoch, body, sig)"| CAP87
    CAP87 -->|"Per-Epoch Depth-6 Quote Tree"| CAP75
    ZK -->|"3. settle_rfq(proof, 12 inputs, memos)"| BN254
    ORA -->|"Live ±5% Collar + Skew Check"| BN254
    BN254 -->|"Spend 4 Nullifiers + Append 2 Notes"| CAP75
    PQ -->|"4. withdraw_margin(M..., secret, nonce, sig)"| CAP87
    CAP87 -->|"Verify Depth-10 Path + Release to M..."| SAC
```

---

## 2. Cryptographic Specification (Audit-Hardened v3)

### 2.1 Unified CAP-75 Poseidon Construction
All on-chain 2-to-1 hashes use a single `circomlib`-identical BN254 Poseidon parameter set (`t = 3`, `d = 5`, `Rf = 8`, `Rp = 57`, capacity `0` at index `0`) with explicit canonical BN254 `Fr` range checks (`< r`):

- **ML-DSA-65 Key Fingerprint**: `pk_hash = uint248_be(SHA-256(ml_dsa_pk)[1..32])`, computed on-chain during `register_desk` / `bootstrap_session`, with duplicate `PkHashUsed(pk_hash)` rejection (preventing single-key wash trading across desk IDs).
- **Load-Bearing Updatable ASP Tree (`ASP_TREE_DEPTH = 10`, 1,024 Desks)**:
  - Leaf: `asp_leaf = H2(desk_id, pk_hash)`.
  - Onboarding (`register_desk`) appends the new root to an 8-root `AspRootHistory` ring buffer so concurrent in-flight settlements do not abort.
  - Sanctioning (`revoke_desk(desk_id)`) zeros the desk's leaf in `O(10)` sparse Poseidon updates, marks `DeskRevoked(desk_id) = true`, and **immediately clears `AspRootHistory`**, halting any pending settlements involving the revoked institution.
- **Hiding Salt Commitment (Closes Deposit -> Settle Nullifier Linkability)**:
  - Off-chain desk samples secret `(note_secret, note_nonce)` (`note_secret != 0`) and computes `salt_comm = H2(note_secret, note_nonce)`.
  - On-chain `deposit_margin` receives **ONLY `salt_comm`** (never `note_secret`), computes `note_comm = H2(H2(desk_id, quote_bal), H2(base_bal, salt_comm))`, enforces `balance_after - balance_before == amount`, deduplicates via `DepositCommUsed(note_comm)`, and NEVER computes or persists a spending nullifier during deposit.
  - Inside `DarkRFQSettle.circom` and `withdraw_margin`, the spending nullifier is `note_nullifier = H2(H2(desk_id, note_secret), note_comm)`. Because `note_secret` is absent from `deposit_margin` calldata and storage, validators and Stellar Expert **cannot link `deposit_margin` to `settle_rfq` nullifiers**.
  - Post-trade note recovery: `new_note_secret = H2(old_note_secret, body_salt)`, `new_salt_comm = H2(new_note_secret, 1)` (`POST_TRADE_NOTE_NONCE = 1`), paired with encrypted AES-256-GCM settlement memos (`<= 96B` each, contract cap `128B`) emitted in `RfqSettledEvent` containing `(fill_size, exec_price, new_quote, new_base)`. Memo encryption keys are derived from `SHA-256("VEIL30:MEMO:V3:" || old_note_secret)`—strictly separate from `new_note_secret` so `withdraw_margin` never discloses a memo decryption key. Because `settle_rfq` is permissionless, memos are best-effort recovery hints while funds remain unconditionally recoverable via deterministic `H2(old_note_secret, body_salt)`.
- **Ownership- & Epoch-Bound Per-Epoch Quote Tree (`QUOTE_TREE_DEPTH = 6`, 64 Quotes / Epoch)**:
  - `quote_body_comm = Poseidon(6)(side, limit_price, size, body_salt, cancel_secret, epoch_id)`.
  - `bound_quote_comm = H2(H2(desk_id, epoch_id), quote_body_comm)` computed on-chain in `commit_quote` and inserted into `epoch_id`'s isolated Depth-6 Quote Tree (supporting unlimited epochs with `MAX_QUOTES_PER_DESK_PER_EPOCH = 8`).
  - `quote_nullifier = H2(bound_quote_comm, cancel_secret)`.
  - `cancel_quote(epoch_id, desk_id, quote_body_comm, cancel_secret, ml_dsa_sig)` verifies `ml_dsa_65_verify`, recomputes `bound_comm`, **requires `QuoteCommitSeen(bound_comm)` exists** (proving `desk_id` owns that exact quote and eliminating cross-desk cancel griefing), and spends `quote_nullifier` without revealing `body_salt`, `side`, `limit_price`, or `size`.

### 2.2 Canonical Domain-Separated ML-DSA-65 Payloads (CAP-87 v3)
- **`VEIL30:QUOTE:V3`**: `network_id (32B) || contract_strkey || epoch_id (8B BE) || desk_id (8B BE) || quote_body_comm (32B BE)`
- **`VEIL30:CANCEL:V3`**: `network_id (32B) || contract_strkey || epoch_id (8B BE) || desk_id (8B BE) || quote_body_comm (32B BE) || cancel_secret (32B BE)`
- **`VEIL30:WITHDRAW:V3`**: `network_id (32B) || contract_strkey || to_address_strkey || has_muxed_id (1B) || muxed_id (8B BE) || desk_id (8B BE) || quote_bal (16B BE) || base_bal (16B BE) || note_secret (32B BE) || note_nonce (32B BE)`

### 2.3 `DarkRFQSettle.circom` v3 Invariants (22,145 Non-Linear Constraints, 0 Unconstrained Signals)
1. **64-Bit Range Checks**: `Num2Bits(64)` / `LessEqThan(64)` on all balances, sizes, prices, notionals, and post-trade balances preventing BN254 `Fr` wrap-around.
2. **Exact Midpoint Pricing**: `2 * exec_price + mid_rem === buyer_limit_price + seller_limit_price` with `mid_rem * (mid_rem - 1) === 0` (eliminates coordinator spread extraction).
3. **Exact Full-Possible Fill**: `fill_size === min(buyer_size, seller_size)` via `LessEqThan(64)` selector (eliminates 1-stroop dust quote-burning griefing).
4. **Exact Fixed-Point Clearing (`PRICE_SCALE = 10^7`)**: `fill_size * exec_price === notional * 10^7 + notional_rem`, `0 <= notional_rem < 10^7`, `fill_size > 0`, `notional > 0`.
5. **Anti-Wash-Trading & Compliance**: `buyer_desk_id !== seller_desk_id`, Depth-10 ASP inclusion, Depth-6 per-epoch Quote Tree inclusion, Depth-10 Balance Tree inclusion, and live RedStone collar containment (`live_min <= proof_min_price <= exec_price <= proof_max_price <= live_max`).

### 2.4 Soroban Protocol 30 Storage & Oracle Hardening
- **Instance-Backed Singleton Tree State**: Core roots, zeros, filled subtrees, ASP root history, and counters reside in Instance storage, extended on every mutating call and via permissionless `extend_ttl()` on both `Veil30Clearinghouse` and `tUSTB`. `DeskInfo(desk_id)` TTL is bumped on every read, while `BalRootHistory` / spent nullifiers / per-epoch quote nodes reside in Persistent storage (30-day TTL bump on writes).
- **Immutable Epochs**: `open_epoch` rejects already-opened `epoch_id`s (`EpochAlreadyExists #35`), preventing expired-epoch resurrection or deadline shortening.
- **Oracle Safety**: Rejects zero/negative prices, stale packages (`min(package_ts, write_ts)`), future-skewed timestamps (`> now + 300s`, `Error #39`), and caps `max_spread_bps <= 1_000` (±10%) and `max_oracle_age_sec <= 86_400` in `__constructor`.

---

## 3. Trusted Setup Provenance & Reproducibility

- **Phase 1 Ceremony**: Official Ethereum Foundation PSE **Perpetual Powers of Tau** (`ppot_0080_15.ptau`, $2^{15} = 32,768$ constraint capacity).
- **Phase 2 Ceremony (`npm run build:circuit`)**: 3 independent random Phase 2 contributions + final public beacon (`2c6393d80cbcefdf2b20fb8ebafb392f37109b5a6d8384d69380111170f3f8ab`, $2^{10}$ iterations), verified via `snarkjs zkey verify` -> **`ZKey Ok!`**.
- **Canonical Artifact SHA-256 Checksums**:
  - `DarkRFQSettle.r1cs`: `806ffba2bc84df1822c89e00c2f24e71209e7f3030210951ab312bdfb71e47a0`
  - `DarkRFQSettle.wasm`: `9bc6e7f5124c4cfa5ea77bd10ba24ed5efb53f281e5998bd9d193aaf529d1dd8`
  - `DarkRFQSettle_final.zkey`: `658105a13b6e5d146e6383261915fee08a3ecdf941071d07575a76fb149049d9`
  - `verification_key.json`: `0082f69bffa9652e518bcaa05ccf5db4e14d62a673dab9d428ef9623fb11a9e9`
- *Mainnet Note*: Production deployment would replace the local 3-step Phase 2 ceremony with a multi-organization ceremony or universal-SRS proving system over the same R1CS.

---

## 4. Honest Security Boundaries & Roadmap

1. **Off-Chain Matcher Visibility**: Because a single Groth16 proof joins both desks' witnesses, the off-chain RFQ Coordinator sees plaintext bids/asks in memory during matching, while **zero** trade metadata reaches Stellar validators or Stellar Expert and Groth16 cryptographically prevents custody theft, spread manipulation, dust fills, insolvency, or collar breaches. Phase 2 replaces the local prover with a confidential TEE (SGX/Nitro) or 2PC/Collaborative SNARK without modifying the Soroban verifier.
2. **Outer Fee Envelope & Admin Governance**: Protocol 30's CAP-87 verifies ML-DSA-65 natively inside Soroban, while outer Stellar L1 fee envelopes remain Ed25519 (fee-relayed). In production, `admin` should be a CAP-87 ML-DSA-65 multisig smart-account contract rather than a single Ed25519 account.
3. **1-Hop Exit Boundary vs Multi-Round Netting**: `deposit_margin` and `withdraw_margin` interact with public L1 SAC/SEP-41 balances. While v3 completely closes `deposit -> settle` nullifier linkability via `salt_comm`, exiting immediately after 1 trade reveals the desk's post-trade balances on L1 (`withdraw_margin`); multi-round in-tree netting before withdrawal (or a dedicated ~3k-constraint ZK exit proof) preserves end-to-end exit privacy.
4. **RWA NAV Oracle**: The Testnet sandbox uses RedStone's live `XLM/USD` feed (`InverseUsd` assuming `$1.00` demo `tUSTB` par) with a 24h Testnet heartbeat tolerance. Production yield-bearing T-Bills (e.g., USTB/OUSG) pair two feeds (`base_nav_usd / quote_usd`) with a `300s` staleness bound and `±50–100 bps` collar.
