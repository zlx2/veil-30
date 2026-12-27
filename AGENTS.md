# VEIL-30 Engineering Standards & Agent Governance (`AGENTS.md`)

This repository was engineered with strict cryptographic discipline and automated cross-language verification. Contributors and AI coding agents must adhere to the following invariants:

## Hard Cryptographic & Protocol 30 Guardrails
1. **SDK & CLI Lock**: Always use `soroban-sdk = { version = "30.0.0", features = ["hazmat-crypto"] }` with `stellar-cli >= 30.0.1` and target `wasm32v1-none`. Never introduce dependencies pinned to older `soroban-sdk` majors (e.g., `stellar-accounts 0.8.0`).
2. **CAP-84 Storage Rule**: Never use `MuxedAddress` as a Soroban storage key. Always validate `desk_muxed.address() == env.current_contract_address()` and extract `desk_muxed.id()` (`u64`) before indexing storage.
3. **CAP-87 Parameter Order**: In `@noble/post-quantum >= 0.5.0`, always pass `(msg, secretKey, { context })` to `ml_dsa65.sign` and `(sig, msg, publicKey, { context })` to `ml_dsa65.verify`. Domain contexts must match `CTX_QUOTE = "VEIL30:QUOTE:V3"`, `CTX_CANCEL = "VEIL30:CANCEL:V3"`, and `CTX_WITHDRAW = "VEIL30:WITHDRAW:V3"` byte-for-byte.
4. **BN254 EIP-197 G2 Ordering**: Always serialize `Bn254G2Affine` as `be32(x_c1) || be32(x_c0) || be32(y_c1) || be32(y_c0)` when bridging `snarkjs` to Soroban.
5. **Circom Soundness**: Never perform unchecked field subtraction or comparisons in Circom; enforce `Num2Bits(64)` and `LessEqThan(64)` on all amounts and prices, plus exact midpoint (`2*exec + mid_rem == bid + ask`) and anti-dust `min(buyer, seller)` fill constraints.
6. **CAP-88 Timestamp Safety**: Never assume strictly increasing integer-second `env.ledger().timestamp()` between consecutive Protocol 30 ledgers.

## Verification Checklist Before Any Commit
- `npm run test:circuit` — 22/22 valid + adversarial Circom v3 circuit soundness tests pass.
- `cargo test --workspace -- --nocapture` — all 26 Rust Soroban contract tests (golden Groth16, ML-DSA-65, cross-desk cancel, `revoke_desk`, non-mocked auth, `burn_from`) pass (`settle_rfq` ~60.5% CPU budget).
- `cargo clippy --all-targets -- -D warnings` — zero warnings.
- `npm run build` — strict TypeScript check and static production Vite build pass.
- `npm run verify -- scripts/reference-receipt.json` — all 8/8 independent cryptographic & live Testnet checks (incl. full 1,280B VK, WASM hash & `salt_comm` unlinkability) pass.
