# VEIL-30 — Post-Quantum, Zero-Knowledge Institutional RWA & Treasury Sealed-Bid Clearinghouse

[![CI](https://github.com/zlx2/veil-30/actions/workflows/ci.yml/badge.svg)](https://github.com/zlx2/veil-30/actions/workflows/ci.yml)
[![Deploy Pages](https://github.com/zlx2/veil-30/actions/workflows/deploy-pages.yml/badge.svg)](https://zlx2.github.io/veil-30/)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Zero--Wallet_Terminal-10b981?style=flat)](https://zlx2.github.io/veil-30/)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol_30_(CAP--75%2F84%2F87%2F88)-38bdf8?style=flat)](https://stellar.expert/explorer/testnet/contract/CA5EUBHN3OLYZVPAKMA65KFVFGSQXRIYDZUY3Z77CVTXBNLK2YUW2RGC)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)](./LICENSE)

> **Live Zero-Wallet Demo**: **[https://zlx2.github.io/veil-30/](https://zlx2.github.io/veil-30/)** · **Built for Stellar Hacks: Full Orbit 2026 ("The '26 Year in Review")**
>
> **Two institutional desks fund one Soroban clearinghouse via zero-reserve `CAP-84 W…` muxed addresses, commit sealed RWA quotes authenticated with NIST Post-Quantum `CAP-87 ML-DSA-65` into an unlinkable Poseidon Quote Tree, and settle atomically inside a live RedStone oracle price collar verified by native `BN254 Groth16` + `CAP-75 Poseidon`—exposing zero counterparty identities, zero trade direction, zero sizes, and zero limit prices on-chain.**

<p align="center">
  <img src="./docs/screenshot-desk.png" alt="VEIL-30 Settlement Desk — Live RedStone Collar & Dual Ledger Privacy Contrast" width="100%" />
</p>

<details>
<summary><strong>Preview: Live Soroban VM Cryptographic Attack Lab (4/4 Blocked On-Chain)</strong></summary>
<p align="center">
  <img src="./docs/screenshot-attack-lab.png" alt="VEIL-30 Attack Lab — 4/4 Live Soroban VM Attacks Blocked" width="100%" />
</p>
</details>

---

## Why VEIL-30 Fits Stellar 2026 ("Full Orbit")

In 2026, Stellar matured into an institutional Real-World Asset (RWA) & tokenized treasury settlement rail while shipping four landmark protocol upgrades. VEIL-30 weaves **all four** into a single non-gimmick institutional financial primitive—every protocol feature is a mathematical necessity:

| Stellar 2026 Upgrade | How VEIL-30 Uses It | Measured Live Testnet Cost |
| :--- | :--- | :---: |
| **P25/26 Native BN254 Groth16** (`g1_msm` + `pairing_check`) | Verifies 15,906-constraint `DarkRFQSettle.circom` unlinkable settlement proof over **12 on-chain public inputs** (Quote Tree inclusion, load-bearing ASP compliance, solvency, deterministic anti-bricking salts, limit prices, oracle collar, value conservation) | **56.36M / 100M CPU** (`settle_rfq` total, 43.6% headroom) |
| **P25/26 CAP-75 Native Poseidon** (`poseidon_permutation`) | Maintains Depth-4 ASP whitelist tree, Depth-4 unlinkable Quote Tree, and Depth-8 shielded margin Merkle tree on-chain; `bootstrap_session` reuses one `PoseidonEngine` across batch desk onboarding | **15.79M / 100M CPU** (`bootstrap_session`: 2 desks + Epoch #1) |
| **P30 CAP-87 NIST FIPS-204 ML-DSA-65** (`ml_dsa_65_verify`) | Quantum-resistant authorization (`1,952B` PK, `3,309B` sig, domain-separated `VEIL30:QUOTE:V1` / `VEIL30:CANCEL:V1` / `VEIL30:WITHDRAW:V1`) for quote commit, cancellation, and treasury exit | **12.51M / 100M CPU** (`commit_quote` incl. Quote Tree insert, 12.5%) |
| **P30 CAP-84 Muxed Contract Addresses** (`W…`) | Zero-reserve multi-desk deposit routing into a single shared clearinghouse vault with native SAC `to_muxed_id` event attribution + anti-DoS `min_deposit_amount` | **19.40M / 100M CPU** (`deposit_margin`, 0 XLM incremental reserve) |
| **P30 CAP-88 Millisecond Ledger Safety + Atomic `__constructor`** | Atomic deployment/initialization (zero front-running), explicit Soroban `extend_ttl` storage lifecycle, and CAP-88-safe epoch deadline guards (`<=`) | **26.14M / 100M CPU** (atomic `__constructor` deploy) |
| **Live RedStone Testnet Oracle** | Cross-contract live `XLM/USD` feed (`CBIHT4HVR…`) with strict `min(package_timestamp, write_timestamp)` freshness enforcement and ±5.00% fair execution collar | **1.15M CPU** cross-contract read |

---

## How to Run (Zero Wallet, Zero Config, 60 Seconds)

### 1. Run the Zero-Wallet Institutional Terminal Locally (or Open [Live Demo](https://zlx2.github.io/veil-30/))
```bash
git clone https://github.com/zlx2/veil-30.git && cd veil-30
npm install
npm --prefix web install
npm run dev
```
Open the local URL (default `http://localhost:5173`) and click **`Run Full Live Demo`** (1-click end-to-end) or **`Step-by-Step`** (interactive per-step control):
1. **Parallel Auto-Funding & Atomic Deployment**: Dual Friendbot funding + parallel atomic `Veil30Clearinghouse` deployment (`Operation.createCustomContract` + `__constructor`) & `tUSTB` minting, followed by single-tx `bootstrap_session` onboarding both ML-DSA-65 desks and Epoch #1—zero Freighter wallet, zero CAPTCHA, zero state collisions across concurrent judges.
2. **CAP-84 `W…` Margin Deposits**: Routes `100 XLM` (Desk Alpha) + `10 tUSTB` (Desk Beta) through zero-reserve `W…` muxed addresses into the on-chain Depth-8 CAP-75 Poseidon Balance Tree.
3. **Unlinkable Sealed Quotes + Browser Groth16 Settlement**: Adjust sealed bid/ask prices inside the live RedStone ±5% collar gauge, sign with **ML-DSA-65** (~16ms), seal into the Depth-4 Quote Tree, prove the 15,906-constraint **BN254 Groth16** circuit in browser WASM (zero COOP/COEP headers), and settle atomically on Testnet.
4. **Instant Live Soroban VM Attack Lab**: Switch to the **Attack Lab** tab and fire all 4 live Soroban VM attack simulations (works immediately against the verified Reference Clearinghouse or your live isolated session): tampered balance note -> `#29`, +10% oracle collar manipulation -> `#28`, 1-bit flipped ML-DSA-65 signature -> `Crypto InvalidInput`, historical quote replay -> `#21`.
5. **Post-Quantum Exit & Offline Audit**: Withdraw Desk Alpha's settled `tUSTB` + `XLM` using **ML-DSA-65**, export the receipt JSON from **Benchmarks & Audit**, and verify it independently with the 7-check CLI below.

### 2. Independent 7-Check Offline + On-Chain Verifier CLI
Verify our pre-recorded reference Testnet settlement (or any receipt JSON downloaded from the web terminal):
```bash
npm run verify -- scripts/reference-receipt.json
```
Expected output:
```text
[PASS 1/7] Offline BN254 Groth16 proof verified mathematically (12 public inputs valid)
[PASS 2/7] All 8 Stellar Testnet transactions confirmed SUCCESS on-chain
[PASS 3/7] CAP-84 W... muxed transfer events verified on-chain (to_muxed_id confirmed for both desks)
[PASS 4/7] On-chain rfq_settled_event matches Groth16 public signals bit-for-bit & leaks ZERO identities/quotes/prices/sizes
[PASS 5/7] On-chain RedStone collar containment verified: proof=[8.1770, 8.7702] ⊆ live=[8.0499, 8.8973] XLM/tUSTB
[PASS 6/7] Live Testnet ledger storage confirms all 4 nullifiers (2 balance + 2 unlinkable quote) permanently spent
[PASS 7/7] Live on-chain contract VerificationKey matches canonical verification_key.json bit-for-bit
VERDICT: ALL 7 CRYPTOGRAPHIC & ON-CHAIN AUDIT CHECKS PASSED (100%)
```

---

## Verified Live Stellar Testnet Deployments & Transaction Proofs

All contracts were compiled with `soroban-sdk = "30.0.0"` (`hazmat-crypto`), `stellar-cli 30.0.1`, `wasm32v1-none`, zero `clippy -D warnings` issues:

- **Reference `Veil30Clearinghouse` Contract**: [`CA5EUBHN3OLYZVPAKMA65KFVFGSQXRIYDZUY3Z77CVTXBNLK2YUW2RGC`](https://stellar.expert/explorer/testnet/contract/CA5EUBHN3OLYZVPAKMA65KFVFGSQXRIYDZUY3Z77CVTXBNLK2YUW2RGC)
  - Verified Uploaded WASM Hash: `37e6506b1f7d0070b1c5969949c3af1580d6ef08968da9fffdbfc7734ed0054f` (`40,807 bytes` optimized)
- **Demo Tokenized U.S. Treasury Bill (`tUSTB`, SEP-41 + CAP-84 + TTL)**: [`CB6AZUDQXUPO5EXENOSE7UT3LL4UNCM2U7MP7G5YV3N7AM3S72A22BJR`](https://stellar.expert/explorer/testnet/contract/CB6AZUDQXUPO5EXENOSE7UT3LL4UNCM2U7MP7G5YV3N7AM3S72A22BJR) (`6,385 bytes` optimized)
- **Native Testnet XLM SAC**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Live RedStone Testnet Oracle**: `CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3`
- **Compatible Testnet USDC SAC**: `CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`

### Reference Lifecycle Transactions (Clickable on Stellar Expert)

| Step | Action | Testnet Transaction | Soroban CPU Budget |
| :--- | :--- | :--- | :---: |
| 1 | Atomic `__constructor` Deploy (BN254 VK + RedStone + 3 Trees) | [`db6083e6…77ad9`](https://stellar.expert/explorer/testnet/tx/db6083e68b9d263abaa47854cce3db1e57f88994a7897203e838658207377ad9) | 26.14M (26.1%) |
| 2 | `bootstrap_session` (Desk Alpha + Beta ML-DSA-65 + Epoch #1 in 1 tx) | [`692d642a…5e0f094`](https://stellar.expert/explorer/testnet/tx/692d642a70e02983d9f597552484307c9723a935777d1a2399550ba5d5e0f094) | 15.79M (15.8%) |
| 3 | `deposit_margin` Alpha (`W…` 100 XLM) & Beta (`W…` 10 tUSTB) | [`9faeac8d…4d2f3eb`](https://stellar.expert/explorer/testnet/tx/9faeac8db7c2d5c34ce2ae6811d790e02db5f823ca759f4a3bb451e3d4d2f3eb) / [`3b73b9d6…6bef0`](https://stellar.expert/explorer/testnet/tx/3b73b9d6dde4e14729ef35300d7dd33f5fd109e7808e711b1bd68e79af86bef0) | 19.40M (19.4%) |
| 4 | `commit_quote` Alpha & Beta (`CAP-87 ML-DSA-65` + Quote Tree) | [`040597d0…54cfd0`](https://stellar.expert/explorer/testnet/tx/040597d01df4c62741f411126f46bd919ae1cdd5e023d9bbc20249a12e54cfd0) / [`b0f0fd27…504960`](https://stellar.expert/explorer/testnet/tx/b0f0fd273cad24b81e29e1a8a477a7b79501e9922b14cb082f45d42400504960) | 12.51M (12.5%) |
| 5 | **`settle_rfq` (12-Input Unlinkable BN254 Groth16 + RedStone)** | [`c40e2c8a…565ec`](https://stellar.expert/explorer/testnet/tx/c40e2c8a015de0fb51d3cfa30701ac8ef6edd28878d890da2c3ac2a3d6d565ec) | **56.36M (56.4%)** |
| 6 | **`withdraw_margin` (ML-DSA-65 + CAP-75 Poseidon Exit)** | [`8e29f77e…6f768`](https://stellar.expert/explorer/testnet/tx/8e29f77e59f01e8f4fc240eaa6ae149d8d188dc0c59c3fcb209087f61f06f768) | **20.48M (20.5%)** |

---

## Reproducible Testing & Build Commands

```bash
# 1. Run Circom circuit valid + 11 adversarial attack soundness tests
npm run test:circuit

# 2. Run Rust Soroban contract tests (cross-language golden Groth16 + ML-DSA-65 + cancel + attacks + CPU metering)
cargo test -p veil30-clearinghouse -p veil30-tustb-token -- --nocapture

# 3. Verify zero lint warnings
cargo clippy -p veil30-clearinghouse -p veil30-tustb-token -- -D warnings

# 4. Build optimized Protocol 30 WASM binaries
stellar contract build --manifest-path contracts/clearinghouse/Cargo.toml
stellar contract build --manifest-path contracts/tustb_token/Cargo.toml

# 5. Build static web terminal bundle (includes vercel.json & Cloudflare _headers for 1-click deploy)
npm run build
```

### 1-Click Cloud Deployment (Vercel / Cloudflare Pages)
- **Vercel**: Import this repository directly — root `vercel.json` automatically configures `installCommand`, `buildCommand`, `outputDirectory: "web/dist"`, and immutable caching headers for `/zk/*.wasm` and `/zk/*.zkey`.
- **Cloudflare Pages**: Set Build Command to `npm --prefix web install && npm --prefix web run build` and Build Output Directory to `web/dist` (`web/public/_headers` handles WASM MIME & caching automatically).

---

## Repository Structure

```text
veil-30/
├── circuits/
│   └── DarkRFQSettle.circom         # Single 15,906-constraint unlinkable BN254 Groth16 settlement circuit
├── contracts/
│   ├── clearinghouse/               # Veil30Clearinghouse Soroban Protocol 30 contract (modular Rust)
│   ├── tustb_token/                 # Demo SEP-41 + CAP-84 + TTL tokenized U.S. Treasury Bill (tUSTB)
│   └── gate_probe/                  # Phase 0 cryptographic seam verification contract
├── shared/
│   └── veil30-crypto.mjs            # Canonical cross-language Poseidon, Merkle, EIP-197 & canonical message builders
├── cli/
│   └── verify-receipt.mjs           # Independent 7-check offline + on-chain receipt auditor (`npm run verify`)
├── scripts/
│   ├── test-circuit.mjs             # Valid + 11 adversarial circuit attack test suite
│   ├── gen-rust-golden.mjs          # Generates cross-language Rust <-> JS <-> Circom golden fixture
│   ├── deploy-and-verify-testnet.mjs# Full Testnet deployment + E2E lifecycle + 5 attack proofs
│   └── reference-receipt.json       # Verified live Testnet receipt for `npm run verify`
├── web/                             # React 19 + Vite + TypeScript strict Zero-Wallet Terminal
├── DESIGN.md                        # Deep cryptographic specification, trusted setup & honest trust model
└── AGENTS.md                        # Engineering standards & AI agent governance notes
```

---

## License

MIT
