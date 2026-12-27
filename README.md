# VEIL-30 — Post-Quantum, Zero-Knowledge Institutional RWA & Treasury Clearinghouse (v3 Hardened)

[![CI](https://github.com/zlx2/veil-30/actions/workflows/ci.yml/badge.svg)](https://github.com/zlx2/veil-30/actions/workflows/ci.yml)
[![Deploy Pages](https://github.com/zlx2/veil-30/actions/workflows/deploy-pages.yml/badge.svg)](https://zlx2.github.io/veil-30/)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Zero--Wallet_Terminal-10b981?style=flat)](https://zlx2.github.io/veil-30/)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol_30_(CAP--75%2F84%2F87)-38bdf8?style=flat)](https://stellar.expert/explorer/testnet/contract/CBVZXO5IS3R7BRBGROK2OE6V2WJ6QZUSF5Z6YENEP5AS7DNC4ORKUWDP)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)](./LICENSE)

> **Live Zero-Wallet Demo**: **[https://zlx2.github.io/veil-30/](https://zlx2.github.io/veil-30/)** · **Built for Stellar Hacks: Full Orbit 2026 ("The '26 Year in Review")**
>
> **Clear Tokenized Treasuries. Leak Nothing On-Chain.** Two institutional desks deposit into one Soroban clearinghouse via zero-reserve **`CAP-84 W…`** muxed addresses (using a hiding **`salt_comm`** commitment so deposits cannot be linked to settlements), commit sealed RWA quotes authenticated with NIST Post-Quantum **`CAP-87 ML-DSA-65`** into a per-epoch Poseidon Quote Tree, settle atomically at **circuit-enforced exact midpoint** inside a live RedStone ±5% oracle collar verified by native **`BN254 Groth16`** + **`CAP-75 Poseidon`** (emitting encrypted AES-256-GCM recovery memos), and exit directly to **`CAP-84 M…`** muxed custodian addresses—exposing zero counterparty identities, trade directions, prices, or sizes in `settle_rfq`.

<p align="center">
  <img src="./docs/screenshot-desk.png" alt="VEIL-30 Settlement Desk — Private Desks, Protocol 30 Veil & Public Zero-Leak Ledger" width="100%" />
</p>

<details>
<summary><strong>Preview: Live Soroban VM Cryptographic Attack Lab (4/4 Rejected by VM in ~0.4s)</strong></summary>
<p align="center">
  <img src="./docs/screenshot-attack-lab.png" alt="VEIL-30 Attack Lab — 4/4 Live Soroban VM Attacks Rejected" width="100%" />
</p>
</details>

---

## Why VEIL-30 Fits Stellar 2026 ("Full Orbit")

VEIL-30 weaves Stellar's native cryptographic and institutional primitives into a single cohesive non-custodial dark clearinghouse—every primitive is load-bearing:

| Stellar Protocol Upgrade | How VEIL-30 v3 Uses It | Measured Live Testnet Cost |
| :--- | :--- | :---: |
| **Native BN254 Groth16** (`g1_msm` + `pairing_check`) | Verifies **22,145-constraint** `DarkRFQSettle.circom` v3 over **12 public inputs**: hiding `salt_comm` unlinkability, exact midpoint pricing (`2*exec + mid_rem == bid + ask`), exact `min(buyer, seller)` anti-dust fill, Depth-10 ASP revocation check, Depth-6 per-epoch Quote Tree, Depth-10 Balance Tree, live RedStone collar | **60.49M / 100M CPU** (`settle_rfq` live Testnet, 39.5% headroom) |
| **CAP-75 Native Poseidon** (`poseidon_permutation`) | Maintains **Depth-10 updatable ASP tree (1,024 desks + `revoke_desk`)**, **Depth-6 per-epoch Quote Tree (64/epoch, unlimited epochs)**, and **Depth-10 Balance Tree (1,024 notes)** on-chain with Instance-stored singletons | **19.37M / 100M CPU** (`deposit_margin` + `salt_comm` + delta check) |
| **P30 CAP-87 NIST FIPS-204 ML-DSA-65** (`ml_dsa_65_verify`) | Quantum-resistant authorization (`1,952B` PK, `3,309B` sig, domain-separated `VEIL30:QUOTE:V3` / `VEIL30:CANCEL:V3` / `VEIL30:WITHDRAW:V3`) for quote commit, ownership-bound cancellation, and two-way muxed exit | **16.77M / 100M CPU** (`commit_quote`) · **9.40M CPU** (`cancel_quote`) |
| **P30 CAP-84 Two-Way Muxed Addresses** (`W…` & `M…`) | Zero-reserve `W…` vault deposits (up to **1,024 desks** = 0 XLM incremental reserve) AND direct `M…` muxed withdrawals back to institutional custodian accounts | **24.20M / 100M CPU** (`withdraw_margin` to `M…` muxed id) |
| **Live RedStone Testnet Oracle** | Cross-contract `read_price_data_for_feed("XLM")` with `min(package_ts, write_ts)` freshness + future-skew guards (`<= now + 300s`) and ±5.00% execution collar *(Testnet tolerance: 24h for Testnet relayer cadence; Mainnet: 300s)* | **~1.2M CPU** cross-contract read |
| **Protocol 30 Runtime Hygiene** | Atomic P22 `__constructor` (validates non-identity G1/G2 VK points), permissionless `extend_ttl()` on both contracts, Instance-backed tree singletons, full SEP-41 `tUSTB` (`burn_from` included), and live RPC ledger header timestamps | **48.1 KB** optimized WASM (`wasm32v1-none`) |

---

## How to Run (Zero Wallet, Zero Config)

### 1. Run the Zero-Wallet Institutional Terminal Locally (or Open [Live Demo](https://zlx2.github.io/veil-30/))
```bash
git clone https://github.com/zlx2/veil-30.git && cd veil-30
npm install
npm --prefix web install
npm run dev
```
Open the local URL (default `http://localhost:5173`):
1. **Instant 0.4s Cryptographic Verification (`Test 4 Attacks`)**: Click **`Test 4 Attacks 0.4s`** in the hero to run 4 real Soroban VM attack simulations directly against the live v3 Reference Clearinghouse:
   - Mutated `new_buyer_note (+1)` on valid Groth16 proof -> `Error(Contract, #29)`
   - +10% Oracle Collar Breach -> `Error(Contract, #28)`
   - 1-bit flipped **real registered** `commitQuoteAlpha` ML-DSA-65 signature -> `Error(Crypto, InvalidInput)`
   - Historical quote & balance nullifier replay -> `Error(Contract, #21)`
2. **Full Live Testnet Cycle (`Run Live Settlement` or `Step-by-Step`)**: Auto-funds fresh ephemeral Testnet accounts via Friendbot, deploys an isolated v3 `Veil30Clearinghouse` atomically via `__constructor`, deposits `100 XLM` + `10 tUSTB` via `CAP-84 W…` with hiding `salt_comm`, seals `CAP-87 ML-DSA-65` quotes, proves the 22,145-constraint **BN254 Groth16** circuit in browser WASM (~1.1s), emits AES-256-GCM encrypted recovery memos in `settle_rfq`, and withdraws directly to a `CAP-84 M…` muxed account. *(Note: 8 sequential Testnet L1 ledger closes take ~45–55s total.)*

### 2. Independent 8-Check Byte-for-Byte Cryptographic & On-Chain Verifier CLI
Verify our live v3 Reference Testnet settlement (or any receipt JSON exported from **Benchmarks & Audit**):
```bash
npm run verify -- scripts/reference-receipt.json
```
Verified output against live Stellar Testnet:
```text
[PASS 1/8] Offline BN254 Groth16 pairing verified mathematically (all 12/12 public signals valid in Fr)
[PASS 2/8] All 8 Stellar Testnet txs SUCCESS; commit_quote (Alpha/Beta) & withdraw_margin strictly verified
[PASS 3/8] Strict CAP-84 two-way muxed transfers verified (exact vault target, W... deposit & M... to_muxed_id)
[PASS 4/8] Strict settle_rfq matches all 12/12 Groth16 signals, encrypted memos (90B/90B), ZERO plaintext leaks
[PASS 5/8] Live Soroban RPC state verified (roots, 4 spent nullifiers, quote/base tokens & RedStone oracle)
[PASS 6/8] Live RedStone oracle collar verified: proof=[8.3915, 9.0002] ⊆ live=[8.2610, 9.1306] XLM/tUSTB
[PASS 7/8] 100% byte-for-byte VK (alpha, beta, gamma, delta + 13 IC = 1,280B) & WASM hash (74e9f4bb7709...) verified
[PASS 8/8] True deposit -> settle unlinkability verified (XDR salt_comm cannot derive nullifiers; zero DepositSaltUsed keys)
VERDICT: ALL 8/8 CRYPTOGRAPHIC & ON-CHAIN AUDIT CHECKS PASSED (100%)
```

---

## Verified Live Stellar Testnet v3 Deployments & Transaction Proofs

Compiled with `soroban-sdk = "30.0.0"` (`hazmat-crypto`), `stellar-cli 30.0.1`, `wasm32v1-none`, zero `clippy -D warnings` issues:

- **Reference `Veil30Clearinghouse` v3**: [`CBVZXO5IS3R7BRBGROK2OE6V2WJ6QZUSF5Z6YENEP5AS7DNC4ORKUWDP`](https://stellar.expert/explorer/testnet/contract/CBVZXO5IS3R7BRBGROK2OE6V2WJ6QZUSF5Z6YENEP5AS7DNC4ORKUWDP)
  - Optimized WASM Hash: `74e9f4bb7709f1e015da12d99fbe5a203fce26cb8bd6334182d1f07e8cf8c883` (`48,113 bytes`)
- **Demo Tokenized U.S. Treasury Bill (`tUSTB` v3, full SEP-41 incl. `burn_from` + `extend_ttl`)**: [`CCQGV6HJ6NITNLJUFWVLKVX2DPTQ2DW3QTH6CR6OLSWWC4DNOWYQKXEA`](https://stellar.expert/explorer/testnet/contract/CCQGV6HJ6NITNLJUFWVLKVX2DPTQ2DW3QTH6CR6OLSWWC4DNOWYQKXEA)
  - Optimized WASM Hash: `ea9b11ed03a42a74e3780ce05de7a9cb34a6c5a9a0b4a7eb5c448d7fa8fc52f2` (`7,169 bytes`)
- **Native Testnet XLM SAC**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Live RedStone Testnet Oracle**: `CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3`

| Step | Action | Testnet Transaction | Live Testnet CPU |
| :--- | :--- | :--- | :---: |
| 1 | Atomic `__constructor` Deploy (v3 VK + RedStone + Instance Trees) | [`33ef5c65…4194ac9`](https://stellar.expert/explorer/testnet/tx/33ef5c65b8ba858c49e2685541c5f774a27e5cc8e0cfe5c0add2173324194ac9) | Verified |
| 2 | `bootstrap_session` (Depth-10 ASP + Epoch #1 Quote Tree) | [`d3b552f2…2fc704e`](https://stellar.expert/explorer/testnet/tx/d3b552f2c4882f4d7ecf5618e0509423bb84d403427220a2a85928ed92fc704e) | Verified |
| 3 | `deposit_margin` Alpha (`W…` 100 XLM + `salt_comm`) & Beta (`W…` 10 tUSTB) | [`82ccb7d5…cf99f46`](https://stellar.expert/explorer/testnet/tx/82ccb7d5450dedc8c034c4beef62724df59804d997e4580201684cc9fcf99f46) / [`06880da4…76e9db8`](https://stellar.expert/explorer/testnet/tx/06880da4bf20f71ec1c6e9e97dc4ee705de010e7c95831c852d67588976e9db8) | 19.37M (19.4%) |
| 4 | `commit_quote` Alpha & Beta (`VEIL30:QUOTE:V3` + Poseidon6) | [`9dea8f11…5ddd347`](https://stellar.expert/explorer/testnet/tx/9dea8f11028c530baf386511383f8181091dd3c97c34eac0d45a294a35ddd347) / [`edda419f…cb162b8`](https://stellar.expert/explorer/testnet/tx/edda419f44ce19df8d21de828c4bd9b73eec77e59640a39f7c461f3b9cb162b8) | 16.77M (16.8%) |
| 5 | **`settle_rfq` (22,145-Constraint Groth16 + AES-GCM Memos + RedStone)** | [`330aa1cd…c57343a`](https://stellar.expert/explorer/testnet/tx/330aa1cd0d5ac32cc2e2d1513ae34e975d74e4ea95b15fce3cf13c6edc57343a) | **60.49M (60.5%)** |
| 6 | **`withdraw_margin` (ML-DSA-65 + Depth-10 Path -> CAP-84 `M…` Exit)** | [`835b0231…12fd86c`](https://stellar.expert/explorer/testnet/tx/835b02314f2a93b43e86528116c6ba68b93551fbbe265f4e05f06aa8112fd86c) | **24.20M (24.2%)** |
| 7 | `cancel_quote` (Ownership-Bound `VEIL30:CANCEL:V3`) + `extend_ttl` | [`f0c90d14…323ace8b`](https://stellar.expert/explorer/testnet/tx/f0c90d14297f0ff7065fea067c9fd137cd7f58954c6342989f30160e323ace8b) / [`66d01ffe…43d83e4`](https://stellar.expert/explorer/testnet/tx/66d01ffe8b2f90114d5d0c8f2ea6036dac8aaca1477621e131ce0a12843d83e4) | **9.40M (9.4%)** |

---

## Honest Security Boundaries & Trust Model

Full specification and trade-offs are documented in [`DESIGN.md`](./DESIGN.md):
- **Non-Custodial Verifiable Clearinghouse (On-Chain Privacy + Cryptographic Matching Integrity)**: Because one Groth16 witness matches two sealed quotes, the off-chain RFQ Coordinator sees plaintext quote inputs in memory during matching, while **zero** identities, directions, prices, or sizes ever touch Stellar validators or Stellar Expert, and Groth16 mathematically enforces solvency, exact midpoint pricing, exact `min(buyer, seller)` fill, ASP compliance, and RedStone collar bounds. Removing Coordinator visibility is a drop-in Phase 2 upgrade (TEE or 2PC/Collaborative SNARK) requiring zero Soroban contract changes.
- **Trusted Setup Provenance**: Phase 1 uses Ethereum Foundation PSE `ppot_0080_15.ptau` ($2^{15}$); Phase 2 runs 3 independent contributions + a deterministic public beacon verified with `snarkjs zkey verify` (`ZKey Ok!`, reproducible via `npm run build:circuit`). Mainnet deployment would use a multi-organization Phase 2 ceremony or universal SRS.
- **Testnet vs. Mainnet Oracle Parameters**: Deployed Testnet reference uses `max_oracle_age_sec = 86,400` (24h) to accommodate RedStone's public Testnet update cadence (~hourly; live feed age is surfaced directly in the terminal UI). Production Mainnet config tightens to `300s` and `±50–100 bps` with dual-feed RWA NAV pricing.

---

## Reproducible Testing & Build Commands

```bash
# 1. Run 22/22 Circom v3 valid + adversarial circuit soundness tests
npm run test:circuit

# 2. Run all 26 Rust Soroban contract tests (golden Groth16, ML-DSA-65, cross-desk cancel, revoke_desk, non-mocked auth, burn_from)
cargo test --workspace -- --nocapture

# 3. Verify zero lint warnings & compile release Protocol 30 wasm32v1-none binaries (requires stellar-cli >= 30.0.1)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
stellar contract build --package veil30-clearinghouse
stellar contract build --package veil30-tustb-token

# 4. Independently verify live Testnet receipt (8/8 checks incl. full 1,280B VK + WASM hash + unlinkability)
npm run verify -- scripts/reference-receipt.json

# 5. Reproducibly rebuild DarkRFQSettle.circom & 3-contributor Phase 2 zkey (requires circom + ppot_0080_15.ptau)
npm run build:circuit

# 6. Build static web terminal bundle
npm run build
```

---

## License

MIT
