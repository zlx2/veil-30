import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import {
  ASP_TREE_DEPTH,
  BAL_TREE_DEPTH,
  BN254_FR_MODULUS,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  createPoseidonOps,
} from '../shared/veil30-crypto.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const PUBLIC_ZK_DIR = path.join(ROOT_DIR, 'web', 'public', 'zk');
const BUILD_DIR = path.join(ROOT_DIR, 'circuits', 'build', 'dark_rfq');
const resolveArtifact = (pubName, buildRel) => {
  const pubPath = path.join(PUBLIC_ZK_DIR, pubName);
  return fs.existsSync(pubPath) ? pubPath : path.join(BUILD_DIR, buildRel);
};
const WASM_PATH = resolveArtifact('DarkRFQSettle.wasm', 'DarkRFQSettle_js/DarkRFQSettle.wasm');
const ZKEY_PATH = resolveArtifact('DarkRFQSettle_final.zkey', 'DarkRFQSettle_final.zkey');
const VK_PATH = resolveArtifact('verification_key.json', 'verification_key.json');

function makeValidScenario(ops, overrides = {}) {
  const epochId = overrides.epochId ?? 1n;
  const buyerDeskId = overrides.buyerDeskId ?? 1001n;
  const sellerDeskId = overrides.sellerDeskId ?? 2002n;
  const buyerPkHash =
    overrides.buyerPkHash ?? 0x112233445566778899aabbccddeeff00112233445566778899aabbccddeen;
  const sellerPkHash =
    overrides.sellerPkHash ?? 0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccn;

  // ASP Tree (depth 10)
  const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  const bAspIdx = aspTree.insert(ops.aspLeaf(buyerDeskId, buyerPkHash)).index;
  const sAspIdx = aspTree.insert(ops.aspLeaf(sellerDeskId, sellerPkHash)).index;
  const aspRoot = aspTree.root();
  const bAspProof = aspTree.proof(bAspIdx);
  const sAspProof = aspTree.proof(sAspIdx);

  // Shielded Balances with hiding salt commitments: salt_comm = H2(note_secret, note_nonce)
  const buyerOldQuote = overrides.buyerOldQuote ?? 1_000_000_000n;
  const buyerOldBase = overrides.buyerOldBase ?? 0n;
  const buyerOldSecret = overrides.buyerOldSecret ?? 0xaaa111222333444555666777888999n;
  const buyerOldNonce = overrides.buyerOldNonce ?? 101n;
  const buyerOldSaltComm = ops.saltCommitment(buyerOldSecret, buyerOldNonce);

  const sellerOldQuote = overrides.sellerOldQuote ?? 0n;
  const sellerOldBase = overrides.sellerOldBase ?? 100_000_000n;
  const sellerOldSecret = overrides.sellerOldSecret ?? 0xccc111222333444555666777888999n;
  const sellerOldNonce = overrides.sellerOldNonce ?? 202n;
  const sellerOldSaltComm = ops.saltCommitment(sellerOldSecret, sellerOldNonce);

  const balTree = new PoseidonMerkleTree(BAL_TREE_DEPTH, ops.hash2);
  const bOldNote = ops.noteCommitment(buyerDeskId, buyerOldQuote, buyerOldBase, buyerOldSaltComm);
  const sOldNote = ops.noteCommitment(
    sellerDeskId,
    sellerOldQuote,
    sellerOldBase,
    sellerOldSaltComm
  );
  const bBalIdx = balTree.insert(bOldNote).index;
  const sBalIdx = balTree.insert(sOldNote).index;
  const oldBalRoot = balTree.root();
  const bBalProof = balTree.proof(bBalIdx);
  const sBalProof = balTree.proof(sBalIdx);

  // Quotes & Per-Epoch Quote Tree (depth 6)
  const proofMinPrice = overrides.proofMinPrice ?? 80_275_000n;
  const proofMaxPrice = overrides.proofMaxPrice ?? 88_725_000n;
  const buyerLimitPrice = overrides.buyerLimitPrice ?? 85_500_000n;
  const sellerLimitPrice = overrides.sellerLimitPrice ?? 83_500_000n;
  const priceSum = buyerLimitPrice + sellerLimitPrice;
  const execPrice = overrides.execPrice ?? priceSum / 2n;
  const midRem = overrides.midRem ?? priceSum % 2n;

  const buyerSize = overrides.buyerSize ?? 50_000_000n;
  const sellerSize = overrides.sellerSize ?? 60_000_000n;
  const fillSize = overrides.fillSize ?? (buyerSize <= sellerSize ? buyerSize : sellerSize);
  const rawProd = fillSize * execPrice;
  const notional = rawProd / PRICE_SCALE;
  const notionalRem = rawProd % PRICE_SCALE;

  const buyerBodySalt = overrides.buyerBodySalt ?? 0x1010101010101010n;
  const sellerBodySalt = overrides.sellerBodySalt ?? 0x2020202020202020n;
  const buyerCancelSecret = overrides.buyerCancelSecret ?? 0x3030303030303030n;
  const sellerCancelSecret = overrides.sellerCancelSecret ?? 0x4040404040404040n;

  const buyerQuoteComm = ops.fullBoundQuoteCommitment(
    buyerDeskId,
    overrides.buyerSide ?? 0n,
    buyerLimitPrice,
    buyerSize,
    buyerBodySalt,
    buyerCancelSecret,
    overrides.buyerQuoteEpoch ?? epochId
  );
  const sellerQuoteComm = ops.fullBoundQuoteCommitment(
    sellerDeskId,
    overrides.sellerSide ?? 1n,
    sellerLimitPrice,
    sellerSize,
    sellerBodySalt,
    sellerCancelSecret,
    overrides.sellerQuoteEpoch ?? epochId
  );

  const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const bQIdx = quoteTree.insert(buyerQuoteComm).index;
  const sQIdx = quoteTree.insert(sellerQuoteComm).index;
  const quoteRoot = quoteTree.root();
  const bQProof = quoteTree.proof(bQIdx);
  const sQProof = quoteTree.proof(sQIdx);

  const buyerQuoteNullifier = ops.quoteNullifier(buyerQuoteComm, buyerCancelSecret);
  const sellerQuoteNullifier = ops.quoteNullifier(sellerQuoteComm, sellerCancelSecret);

  // Unlinkable note-bound nullifiers (using note_secret, NEVER salt_comm)
  const buyerNullifier = ops.noteNullifier(buyerDeskId, buyerOldSecret, bOldNote);
  const sellerNullifier = ops.noteNullifier(sellerDeskId, sellerOldSecret, sOldNote);

  // Deterministic post-trade secrets & salt commitments (nonce = 1)
  const buyerNewSecret = ops.deriveNextNoteSecret(buyerOldSecret, buyerBodySalt);
  const sellerNewSecret = ops.deriveNextNoteSecret(sellerOldSecret, sellerBodySalt);
  const buyerNewSaltComm = ops.deriveNextSaltComm(buyerNewSecret);
  const sellerNewSaltComm = ops.deriveNextSaltComm(sellerNewSecret);

  const bNewQ = (buyerOldQuote - notional + BN254_FR_MODULUS) % BN254_FR_MODULUS;
  const bNewB = (buyerOldBase + fillSize) % BN254_FR_MODULUS;
  const sNewQ = (sellerOldQuote + notional) % BN254_FR_MODULUS;
  const sNewB = (sellerOldBase - fillSize + BN254_FR_MODULUS) % BN254_FR_MODULUS;

  const newBuyerNote = ops.noteCommitment(buyerDeskId, bNewQ, bNewB, buyerNewSaltComm);
  const newSellerNote = ops.noteCommitment(sellerDeskId, sNewQ, sNewB, sellerNewSaltComm);

  const toStr = (v) => BigInt(v).toString();
  return {
    old_bal_root: toStr(oldBalRoot),
    asp_root: toStr(aspRoot),
    quote_root: toStr(quoteRoot),
    epoch_id: toStr(epochId),
    buyer_quote_nullifier: toStr(buyerQuoteNullifier),
    seller_quote_nullifier: toStr(sellerQuoteNullifier),
    proof_min_price: toStr(proofMinPrice),
    proof_max_price: toStr(proofMaxPrice),
    buyer_nullifier: toStr(buyerNullifier),
    seller_nullifier: toStr(sellerNullifier),
    new_buyer_note: toStr(newBuyerNote),
    new_seller_note: toStr(newSellerNote),

    buyer_desk_id: toStr(buyerDeskId),
    buyer_pk_hash: toStr(buyerPkHash),
    buyer_limit_price: toStr(buyerLimitPrice),
    buyer_size: toStr(buyerSize),
    buyer_body_salt: toStr(buyerBodySalt),
    buyer_cancel_secret: toStr(buyerCancelSecret),
    buyer_old_quote_bal: toStr(buyerOldQuote),
    buyer_old_base_bal: toStr(buyerOldBase),
    buyer_old_note_secret: toStr(buyerOldSecret),
    buyer_old_note_nonce: toStr(buyerOldNonce),
    buyer_bal_path: bBalProof.pathElements.map(toStr),
    buyer_bal_indices: bBalProof.pathIndices.map((x) => x.toString()),
    buyer_asp_path: bAspProof.pathElements.map(toStr),
    buyer_asp_indices: bAspProof.pathIndices.map((x) => x.toString()),
    buyer_quote_path: bQProof.pathElements.map(toStr),
    buyer_quote_indices: bQProof.pathIndices.map((x) => x.toString()),

    seller_desk_id: toStr(sellerDeskId),
    seller_pk_hash: toStr(sellerPkHash),
    seller_limit_price: toStr(sellerLimitPrice),
    seller_size: toStr(sellerSize),
    seller_body_salt: toStr(sellerBodySalt),
    seller_cancel_secret: toStr(sellerCancelSecret),
    seller_old_quote_bal: toStr(sellerOldQuote),
    seller_old_base_bal: toStr(sellerOldBase),
    seller_old_note_secret: toStr(sellerOldSecret),
    seller_old_note_nonce: toStr(sellerOldNonce),
    seller_bal_path: sBalProof.pathElements.map(toStr),
    seller_bal_indices: sBalProof.pathIndices.map((x) => x.toString()),
    seller_asp_path: sAspProof.pathElements.map(toStr),
    seller_asp_indices: sAspProof.pathIndices.map((x) => x.toString()),
    seller_quote_path: sQProof.pathElements.map(toStr),
    seller_quote_indices: sQProof.pathIndices.map((x) => x.toString()),

    exec_price: toStr(execPrice),
    mid_rem: toStr(midRem),
    fill_size: toStr(fillSize),
    notional: toStr(notional),
    notional_rem: toStr(notionalRem),
  };
}

async function expectCircuitReject(name, input) {
  let threw = false;
  try {
    await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
  } catch {
    threw = true;
  }
  if (!threw) {
    throw new Error(`SECURITY FAILURE: Attack "${name}" was ACCEPTED by DarkRFQSettle v3 circuit!`);
  }
  console.log(`  [PASS - REJECTED] ${name}`);
}

async function main() {
  const poseidon = await buildPoseidon();
  const ops = createPoseidonOps(poseidon);
  const vk = JSON.parse(fs.readFileSync(VK_PATH, 'utf8'));

  console.log('=== 1. Valid Institutional Dark RFQ Settlements (v3 Hardened) ===');
  const validInput = makeValidScenario(ops);

  const times = [];
  let lastProof;
  let lastPubs;
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    const res = await snarkjs.groth16.fullProve(validInput, WASM_PATH, ZKEY_PATH);
    times.push(Math.round(performance.now() - t0));
    lastProof = res.proof;
    lastPubs = res.publicSignals;
  }
  const verified = await snarkjs.groth16.verify(vk, lastPubs, lastProof);
  if (!verified) throw new Error('Valid v3 proof #1 failed snarkjs.groth16.verify!');
  if (lastPubs.length !== 12) throw new Error(`Expected 12 public signals, got ${lastPubs.length}`);
  console.log(
    `  [PASS] Valid #1 (even midpoint, buyer_size < seller_size): [${times.join('ms, ')}ms], verified=true, publicSignals=12`
  );

  // Valid #2: Odd-sum midpoint (mid_rem = 1) + seller_size < buyer_size branch
  {
    const oddInput = makeValidScenario(ops, {
      buyerLimitPrice: 85_500_001n,
      sellerLimitPrice: 83_500_000n,
      buyerSize: 70_000_000n,
      sellerSize: 45_000_000n,
    });
    const res = await snarkjs.groth16.fullProve(oddInput, WASM_PATH, ZKEY_PATH);
    const ok = await snarkjs.groth16.verify(vk, res.publicSignals, res.proof);
    if (!ok) throw new Error('Valid v3 proof #2 (odd midpoint + seller_smaller) failed!');
    console.log(
      `  [PASS] Valid #2 (odd midpoint mid_rem=1, seller_size < buyer_size): verified=true`
    );
  }

  console.log('\n=== 2. Adversarial Circuit Soundness Suite (20 Attacks) ===');

  // Attack 1: Tampered salt_comm (wrong note_nonce)
  {
    const bad = makeValidScenario(ops);
    bad.buyer_old_note_nonce = '999999';
    await expectCircuitReject('Attack 1: Tampered salt_comm (wrong note_nonce)', bad);
  }

  // Attack 2: Wrong note_secret
  {
    const bad = makeValidScenario(ops);
    bad.buyer_old_note_secret = '12345678901234567890';
    await expectCircuitReject('Attack 2: Wrong note_secret (cannot spend without secret preimage)', bad);
  }

  // Attack 3: Zero note_secret even if committed in BalTree
  {
    const bad = makeValidScenario(ops, { buyerOldSecret: 0n });
    await expectCircuitReject('Attack 3: Zero note_secret rejected by IsZero guard', bad);
  }

  // Attack 4: Non-midpoint exec_price (valid within limits & collar, but biased +0.5 toward seller)
  {
    const bad = makeValidScenario(ops, {
      execPrice: 85_000_000n,
      midRem: 0n,
    });
    await expectCircuitReject('Attack 4: Non-midpoint exec_price manipulation blocked', bad);
  }

  // Attack 5: Non-boolean mid_rem (mid_rem = 2 shifting exec_price by -1)
  {
    const bad = makeValidScenario(ops, {
      execPrice: 84_499_999n,
      midRem: 2n,
    });
    await expectCircuitReject('Attack 5: Non-boolean mid_rem (=2) blocked', bad);
  }

  // Attack 6: 1-stroop dust fill (fill_size = 1 < min(buyer_size, seller_size))
  {
    const bad = makeValidScenario(ops, { fillSize: 1n });
    await expectCircuitReject('Attack 6: 1-stroop dust fill blocked by min(buyer_size, seller_size)', bad);
  }

  // Attack 7: Over-fill (fill_size = 55M > min(50M, 60M))
  {
    const bad = makeValidScenario(ops, { fillSize: 55_000_000n });
    await expectCircuitReject('Attack 7: Over-fill exceeding min(buyer_size, seller_size) blocked', bad);
  }

  // Attack 8: Side-swap (buyer commits SELL side=1 instead of BUY side=0)
  {
    const bad = makeValidScenario(ops, { buyerSide: 1n });
    await expectCircuitReject('Attack 8: Side-swap (buyer quote committed as SELL) blocked', bad);
  }

  // Attack 9: Wrong epoch_id in bound quote commitment (cross-epoch replay)
  {
    const bad = makeValidScenario(ops, { buyerQuoteEpoch: 2n });
    await expectCircuitReject('Attack 9: Cross-epoch bound quote replay (epoch 2 in epoch 1) blocked', bad);
  }

  // Attack 10: Wrong cancel_secret (nullifier spoofing)
  {
    const bad = makeValidScenario(ops);
    bad.buyer_cancel_secret = '7777777777777777';
    await expectCircuitReject('Attack 10: Wrong cancel_secret / forged quote_nullifier blocked', bad);
  }

  // Attack 11: Non-ASP / revoked institution (wrong pk_hash)
  {
    const bad = makeValidScenario(ops);
    bad.buyer_pk_hash = '123456789';
    await expectCircuitReject('Attack 11: Non-ASP / revoked institution rejected', bad);
  }

  // Attack 12: Wash trading / self-settlement
  {
    const bad = makeValidScenario(ops, { sellerDeskId: 1001n });
    await expectCircuitReject('Attack 12: Self-trade / wash trading rejected', bad);
  }

  // Attack 13: Buyer balance underflow + BN254 Fr wrap-around
  {
    const bad = makeValidScenario(ops, {
      buyerSize: 150_000_000n,
      sellerSize: 150_000_000n,
      sellerOldBase: 200_000_000n,
    });
    await expectCircuitReject('Attack 13: Buyer margin underflow / Fr wrap-around blocked', bad);
  }

  // Attack 14: Seller insufficient base balance
  {
    const bad = makeValidScenario(ops, {
      buyerOldQuote: 2_000_000_000n,
      buyerSize: 110_000_000n,
      sellerSize: 110_000_000n,
      sellerOldBase: 100_000_000n,
    });
    await expectCircuitReject('Attack 14: Seller base balance underflow blocked', bad);
  }

  // Attack 15: 64-bit balance overflow (buyer_old_base_bal + fill_size >= 2^64)
  {
    const maxU64 = (1n << 64n) - 1n;
    const bad = makeValidScenario(ops, {
      buyerOldBase: maxU64 - 10n,
    });
    await expectCircuitReject('Attack 15: Post-trade 64-bit balance overflow blocked', bad);
  }

  // Attack 16: Oracle collar breach (midpoint exceeds proof_max_price)
  {
    const bad = makeValidScenario(ops, {
      buyerLimitPrice: 95_000_000n,
      sellerLimitPrice: 91_000_000n,
      // midpoint = 93_000_000 > proofMaxPrice = 88_725_000
    });
    await expectCircuitReject('Attack 16: Midpoint execution price exceeds oracle collar', bad);
  }

  // Attack 17: Non-boolean Merkle path index
  {
    const bad = makeValidScenario(ops);
    bad.buyer_bal_indices[0] = '2';
    await expectCircuitReject('Attack 17: Non-boolean Merkle path index (=2) blocked', bad);
  }

  // Attack 18: Uncrossed book (buyer_limit_price < seller_limit_price)
  {
    const bad = makeValidScenario(ops, {
      buyerLimitPrice: 83_500_000n,
      sellerLimitPrice: 85_500_000n,
    });
    await expectCircuitReject('Attack 18: Uncrossed book (buyer_limit < seller_limit) blocked', bad);
  }

  // Attack 19: Malicious matchmaker tries to substitute post-trade salt_comm to lock buyer funds
  {
    const bad = makeValidScenario(ops);
    const oldSaltComm = ops.saltCommitment(
      BigInt(bad.buyer_old_note_secret),
      BigInt(bad.buyer_old_note_nonce)
    );
    bad.new_buyer_note = ops
      .noteCommitment(
        1001n,
        BigInt(bad.buyer_old_quote_bal) - BigInt(bad.notional),
        BigInt(bad.fill_size),
        oldSaltComm
      )
      .toString();
    await expectCircuitReject('Attack 19: Matchmaker post-trade salt substitution blocked', bad);
  }

  // Attack 20: Forged quote nullifier (valid quote + cancel_secret, tampered public quote_nullifier)
  {
    const bad = makeValidScenario(ops);
    bad.buyer_quote_nullifier = '1234567890123456789';
    await expectCircuitReject('Attack 20: Forged public buyer_quote_nullifier rejected', bad);
  }

  console.log('\n=== ALL V3 CIRCUIT TESTS (2 VALID + 20 ADVERSARIAL = 22 SCENARIOS) PASSED! ===');
  process.exit(0);
}

main().catch((err) => {
  console.error('CIRCUIT TEST FAILED:', err);
  process.exit(1);
});
