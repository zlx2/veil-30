import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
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

const PUBLIC_ZK_DIR = path.resolve('web/public/zk');
const BUILD_DIR = path.resolve('circuits/build/dark_rfq');
const resolveArtifact = (pubName, buildRel) => {
  const pubPath = path.join(PUBLIC_ZK_DIR, pubName);
  return fs.existsSync(pubPath) ? pubPath : path.join(BUILD_DIR, buildRel);
};
const WASM_PATH = resolveArtifact('DarkRFQSettle.wasm', 'DarkRFQSettle_js/DarkRFQSettle.wasm');
const ZKEY_PATH = resolveArtifact('DarkRFQSettle_final.zkey', 'DarkRFQSettle_final.zkey');
const VK_PATH = resolveArtifact('verification_key.json', 'verification_key.json');

function makeValidScenario(ops) {
  const epochId = 1n;
  const buyerDeskId = 1001n;
  const sellerDeskId = 2002n;
  const buyerPkHash = 0x112233445566778899aabbccddeeff00112233445566778899aabbccddeen;
  const sellerPkHash = 0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccn;

  // ASP Tree (depth 4)
  const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  const bAspIdx = aspTree.insert(ops.aspLeaf(buyerDeskId, buyerPkHash)).index;
  const sAspIdx = aspTree.insert(ops.aspLeaf(sellerDeskId, sellerPkHash)).index;
  const aspRoot = aspTree.root();
  const bAspProof = aspTree.proof(bAspIdx);
  const sAspProof = aspTree.proof(sAspIdx);

  // Balances
  const buyerOldQuote = 1_000_000_000n;
  const buyerOldBase = 0n;
  const buyerOldSalt = 0xaaa111222333444555666777888999n;

  const sellerOldQuote = 0n;
  const sellerOldBase = 100_000_000n;
  const sellerOldSalt = 0xccc111222333444555666777888999n;

  const balTree = new PoseidonMerkleTree(BAL_TREE_DEPTH, ops.hash2);
  const bOldNote = ops.noteCommitment(buyerDeskId, buyerOldQuote, buyerOldBase, buyerOldSalt);
  const sOldNote = ops.noteCommitment(sellerDeskId, sellerOldQuote, sellerOldBase, sellerOldSalt);
  const bBalIdx = balTree.insert(bOldNote).index;
  const sBalIdx = balTree.insert(sOldNote).index;
  const oldBalRoot = balTree.root();
  const bBalProof = balTree.proof(bBalIdx);
  const sBalProof = balTree.proof(sBalIdx);

  // Quotes & Unlinkable Quote Tree (depth 4)
  const oracleMinPrice = 80_275_000n;
  const oracleMaxPrice = 88_725_000n;
  const buyerLimitPrice = 85_500_000n;
  const sellerLimitPrice = 83_500_000n;
  const execPrice = 84_500_000n;

  const buyerSize = 50_000_000n;
  const sellerSize = 60_000_000n;
  const fillSize = 50_000_000n;
  const rawProd = fillSize * execPrice;
  const notional = rawProd / PRICE_SCALE;
  const notionalRem = rawProd % PRICE_SCALE;

  const buyerQuoteSalt = 0x1010101010101010n;
  const sellerQuoteSalt = 0x2020202020202020n;

  const buyerQuoteComm = ops.fullBoundQuoteCommitment(
    buyerDeskId, 0n, buyerLimitPrice, buyerSize, buyerQuoteSalt, epochId
  );
  const sellerQuoteComm = ops.fullBoundQuoteCommitment(
    sellerDeskId, 1n, sellerLimitPrice, sellerSize, sellerQuoteSalt, epochId
  );

  const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const bQIdx = quoteTree.insert(buyerQuoteComm).index;
  const sQIdx = quoteTree.insert(sellerQuoteComm).index;
  const quoteRoot = quoteTree.root();
  const bQProof = quoteTree.proof(bQIdx);
  const sQProof = quoteTree.proof(sQIdx);

  const buyerQuoteNullifier = ops.quoteNullifier(buyerQuoteComm, buyerQuoteSalt);
  const sellerQuoteNullifier = ops.quoteNullifier(sellerQuoteComm, sellerQuoteSalt);

  // Note-bound nullifiers & deterministic next salts
  const buyerNullifier = ops.noteNullifier(buyerDeskId, buyerOldSalt, bOldNote);
  const sellerNullifier = ops.noteNullifier(sellerDeskId, sellerOldSalt, sOldNote);

  const buyerNewSalt = ops.deriveNextNoteSalt(buyerOldSalt, buyerQuoteSalt);
  const sellerNewSalt = ops.deriveNextNoteSalt(sellerOldSalt, sellerQuoteSalt);

  const newBuyerNote = ops.noteCommitment(
    buyerDeskId, buyerOldQuote - notional, buyerOldBase + fillSize, buyerNewSalt
  );
  const newSellerNote = ops.noteCommitment(
    sellerDeskId, sellerOldQuote + notional, sellerOldBase - fillSize, sellerNewSalt
  );

  const toStr = (v) => BigInt(v).toString();
  return {
    old_bal_root: toStr(oldBalRoot),
    asp_root: toStr(aspRoot),
    quote_root: toStr(quoteRoot),
    epoch_id: toStr(epochId),
    buyer_quote_nullifier: toStr(buyerQuoteNullifier),
    seller_quote_nullifier: toStr(sellerQuoteNullifier),
    oracle_min_price: toStr(oracleMinPrice),
    oracle_max_price: toStr(oracleMaxPrice),
    buyer_nullifier: toStr(buyerNullifier),
    seller_nullifier: toStr(sellerNullifier),
    new_buyer_note: toStr(newBuyerNote),
    new_seller_note: toStr(newSellerNote),

    buyer_desk_id: toStr(buyerDeskId),
    buyer_pk_hash: toStr(buyerPkHash),
    buyer_limit_price: toStr(buyerLimitPrice),
    buyer_size: toStr(buyerSize),
    buyer_quote_salt: toStr(buyerQuoteSalt),
    buyer_old_quote_bal: toStr(buyerOldQuote),
    buyer_old_base_bal: toStr(buyerOldBase),
    buyer_old_note_salt: toStr(buyerOldSalt),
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
    seller_quote_salt: toStr(sellerQuoteSalt),
    seller_old_quote_bal: toStr(sellerOldQuote),
    seller_old_base_bal: toStr(sellerOldBase),
    seller_old_note_salt: toStr(sellerOldSalt),
    seller_bal_path: sBalProof.pathElements.map(toStr),
    seller_bal_indices: sBalProof.pathIndices.map((x) => x.toString()),
    seller_asp_path: sAspProof.pathElements.map(toStr),
    seller_asp_indices: sAspProof.pathIndices.map((x) => x.toString()),
    seller_quote_path: sQProof.pathElements.map(toStr),
    seller_quote_indices: sQProof.pathIndices.map((x) => x.toString()),

    exec_price: toStr(execPrice),
    fill_size: toStr(fillSize),
    notional: toStr(notional),
    notional_rem: toStr(notionalRem),
  };
}

function rebuildQuoteTree(ops, input, bComm, sComm) {
  const qt = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const bi = qt.insert(bComm).index;
  const si = qt.insert(sComm).index;
  input.quote_root = qt.root().toString();
  input.buyer_quote_path = qt.proof(bi).pathElements.map((x) => x.toString());
  input.buyer_quote_indices = qt.proof(bi).pathIndices.map((x) => x.toString());
  input.seller_quote_path = qt.proof(si).pathElements.map((x) => x.toString());
  input.seller_quote_indices = qt.proof(si).pathIndices.map((x) => x.toString());
  input.buyer_quote_nullifier = ops.quoteNullifier(bComm, BigInt(input.buyer_quote_salt)).toString();
  input.seller_quote_nullifier = ops.quoteNullifier(sComm, BigInt(input.seller_quote_salt)).toString();
}

async function expectCircuitReject(name, input) {
  let threw = false;
  try {
    await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
  } catch {
    threw = true;
  }
  if (!threw) {
    throw new Error(`SECURITY FAILURE: Attack "${name}" was ACCEPTED by DarkRFQSettle v2 circuit!`);
  }
  console.log(`  [PASS - REJECTED] ${name}`);
}

async function main() {
  const poseidon = await buildPoseidon();
  const ops = createPoseidonOps(poseidon);
  const vk = JSON.parse(fs.readFileSync(VK_PATH, 'utf8'));

  console.log('=== 1. Valid Unlinkable Institutional Dark RFQ Settlement (v2) ===');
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
  if (!verified) throw new Error('Valid proof failed snarkjs.groth16.verify!');
  if (lastPubs.length !== 12) throw new Error(`Expected 12 public signals, got ${lastPubs.length}`);
  console.log(`  [PASS] Valid v2 settlement proved in [${times.join('ms, ')}ms], verified=true, publicSignals=12`);

  console.log('\n=== 2. Adversarial Circuit Soundness Suite (11 Attacks) ===');

  // Attack 1: Insufficient buyer margin + Fr wrap-around
  {
    const bad = makeValidScenario(ops);
    const fill = 150_000_000n;
    const ep = BigInt(bad.exec_price);
    const notl = (fill * ep) / PRICE_SCALE;
    const rem = (fill * ep) % PRICE_SCALE;
    bad.buyer_size = fill.toString();
    bad.seller_size = fill.toString();
    bad.fill_size = fill.toString();
    bad.notional = notl.toString();
    bad.notional_rem = rem.toString();
    const bComm = ops.fullBoundQuoteCommitment(1001n, 0n, BigInt(bad.buyer_limit_price), fill, BigInt(bad.buyer_quote_salt), 1n);
    const sComm = ops.fullBoundQuoteCommitment(2002n, 1n, BigInt(bad.seller_limit_price), fill, BigInt(bad.seller_quote_salt), 1n);
    rebuildQuoteTree(ops, bad, bComm, sComm);
    const bNewSalt = ops.deriveNextNoteSalt(BigInt(bad.buyer_old_note_salt), BigInt(bad.buyer_quote_salt));
    const wrapped = (BigInt(bad.buyer_old_quote_bal) - notl + BN254_FR_MODULUS) % BN254_FR_MODULUS;
    bad.new_buyer_note = ops.noteCommitment(1001n, wrapped, fill, bNewSalt).toString();
    await expectCircuitReject('Attack 1: Insufficient buyer margin + Fr wrap-around underflow', bad);
  }

  // Attack 2: Insufficient seller inventory
  {
    const bad = makeValidScenario(ops);
    const fill = 110_000_000n;
    const ep = BigInt(bad.exec_price);
    const notl = (fill * ep) / PRICE_SCALE;
    const rem = (fill * ep) % PRICE_SCALE;
    bad.buyer_size = fill.toString();
    bad.seller_size = fill.toString();
    bad.fill_size = fill.toString();
    bad.notional = notl.toString();
    bad.notional_rem = rem.toString();
    const bComm = ops.fullBoundQuoteCommitment(1001n, 0n, BigInt(bad.buyer_limit_price), fill, BigInt(bad.buyer_quote_salt), 1n);
    const sComm = ops.fullBoundQuoteCommitment(2002n, 1n, BigInt(bad.seller_limit_price), fill, BigInt(bad.seller_quote_salt), 1n);
    rebuildQuoteTree(ops, bad, bComm, sComm);
    await expectCircuitReject('Attack 2: Insufficient seller base balance', bad);
  }

  // Attack 3: Execution price exceeds oracle collar
  {
    const bad = makeValidScenario(ops);
    const ep = 93_000_000n;
    const fill = BigInt(bad.fill_size);
    const notl = (fill * ep) / PRICE_SCALE;
    const rem = (fill * ep) % PRICE_SCALE;
    bad.buyer_limit_price = 95_000_000n.toString();
    bad.exec_price = ep.toString();
    bad.notional = notl.toString();
    bad.notional_rem = rem.toString();
    const bComm = ops.fullBoundQuoteCommitment(1001n, 0n, 95_000_000n, fill, BigInt(bad.buyer_quote_salt), 1n);
    const sComm = ops.fullBoundQuoteCommitment(2002n, 1n, BigInt(bad.seller_limit_price), BigInt(bad.seller_size), BigInt(bad.seller_quote_salt), 1n);
    rebuildQuoteTree(ops, bad, bComm, sComm);
    await expectCircuitReject('Attack 3: Execution price exceeds RedStone oracle collar', bad);
  }

  // Attack 4: Buyer limit price violation
  {
    const bad = makeValidScenario(ops);
    const highExec = 86_000_000n;
    const fill = BigInt(bad.fill_size);
    const notl = (fill * highExec) / PRICE_SCALE;
    bad.exec_price = highExec.toString();
    bad.notional = notl.toString();
    bad.notional_rem = ((fill * highExec) % PRICE_SCALE).toString();
    await expectCircuitReject('Attack 4: Execution price violates buyer sealed limit price', bad);
  }

  // Attack 5: Seller limit price violation
  {
    const bad = makeValidScenario(ops);
    const lowExec = 83_000_000n;
    const fill = BigInt(bad.fill_size);
    const notl = (fill * lowExec) / PRICE_SCALE;
    bad.exec_price = lowExec.toString();
    bad.notional = notl.toString();
    bad.notional_rem = ((fill * lowExec) % PRICE_SCALE).toString();
    await expectCircuitReject('Attack 5: Execution price violates seller sealed limit price', bad);
  }

  // Attack 6: Non-ASP rogue institution
  {
    const bad = makeValidScenario(ops);
    bad.buyer_pk_hash = '123456789';
    await expectCircuitReject('Attack 6: Non-ASP unauthorized institution rejected', bad);
  }

  // Attack 7: Wash-trading / self-settlement
  {
    const bad = makeValidScenario(ops);
    bad.seller_desk_id = bad.buyer_desk_id;
    await expectCircuitReject('Attack 7: Self-trade / wash-trading rejected', bad);
  }

  // Attack 8: Uncommitted quote forgery (not in Quote Merkle Tree)
  {
    const bad = makeValidScenario(ops);
    bad.quote_root = '999999999999';
    await expectCircuitReject('Attack 8: Uncommitted quote outside Quote Merkle Tree rejected', bad);
  }

  // Attack 9: Zero fill size
  {
    const bad = makeValidScenario(ops);
    bad.fill_size = '0';
    bad.notional = '0';
    bad.notional_rem = '0';
    await expectCircuitReject('Attack 9: Zero fill size dust settlement', bad);
  }

  // Attack 10: Value conservation violation (+1 inflated base)
  {
    const bad = makeValidScenario(ops);
    const bNewSalt = ops.deriveNextNoteSalt(BigInt(bad.buyer_old_note_salt), BigInt(bad.buyer_quote_salt));
    bad.new_buyer_note = ops
      .noteCommitment(1001n, BigInt(bad.buyer_old_quote_bal) - BigInt(bad.notional), BigInt(bad.fill_size) + 1n, bNewSalt)
      .toString();
    await expectCircuitReject('Attack 10: Value conservation violation (+1 inflated base)', bad);
  }

  // Attack 11: Malicious matchmaker tries to brick buyer funds by swapping new_note_salt to old_note_salt!
  {
    const bad = makeValidScenario(ops);
    bad.new_buyer_note = ops
      .noteCommitment(
        1001n,
        BigInt(bad.buyer_old_quote_bal) - BigInt(bad.notional),
        BigInt(bad.fill_size),
        BigInt(bad.buyer_old_note_salt) // Malicious salt reuse attempt!
      )
      .toString();
    await expectCircuitReject('Attack 11: Malicious matchmaker post-trade salt bricking blocked', bad);
  }

  console.log('\n=== ALL V2 CIRCUIT TESTS (1 VALID + 11 ADVERSARIAL ATTACKS) PASSED! ===');
  process.exit(0);
}

main().catch((err) => {
  console.error('CIRCUIT TEST FAILED:', err);
  process.exit(1);
});
