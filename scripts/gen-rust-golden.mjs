import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  ASP_TREE_DEPTH,
  BAL_TREE_DEPTH,
  POST_TRADE_NOTE_NONCE,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  bigIntToBeBytes,
  computePkHash,
  createPoseidonOps,
  encodeG1Bytes,
  encodeG2Bytes,
} from '../shared/veil30-crypto.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const BUILD_DIR = path.join(ROOT_DIR, 'circuits', 'build', 'dark_rfq');
const PUBLIC_ZK_DIR = path.join(ROOT_DIR, 'web', 'public', 'zk');

const resolveArtifact = (buildRel, pubName) => {
  const buildPath = path.join(BUILD_DIR, buildRel);
  if (fs.existsSync(buildPath)) return buildPath;
  const pubPath = path.join(PUBLIC_ZK_DIR, pubName);
  if (fs.existsSync(pubPath)) return pubPath;
  throw new Error(`Missing ZK artifact: checked ${buildPath} and ${pubPath}`);
};

const WASM_PATH = resolveArtifact('DarkRFQSettle_js/DarkRFQSettle.wasm', 'DarkRFQSettle.wasm');
const ZKEY_PATH = resolveArtifact('DarkRFQSettle_final.zkey', 'DarkRFQSettle_final.zkey');
const VK_PATH = resolveArtifact('verification_key.json', 'verification_key.json');

const toHex = (u8) => Buffer.from(u8).toString('hex');
const u256Hex = (n) => toHex(bigIntToBeBytes(n, 32));

async function sha256Node(bytes) {
  return new Uint8Array(crypto.createHash('sha256').update(bytes).digest());
}

async function main() {
  const poseidon = await buildPoseidon();
  const ops = createPoseidonOps(poseidon);
  const vk = JSON.parse(fs.readFileSync(VK_PATH, 'utf8'));

  const buyerSeed = new Uint8Array(32).fill(0x11);
  const sellerSeed = new Uint8Array(32).fill(0x22);
  const buyerKp = ml_dsa65.keygen(buyerSeed);
  const sellerKp = ml_dsa65.keygen(sellerSeed);

  const buyerDeskId = 1001n;
  const sellerDeskId = 2002n;
  const buyerPkHash = await computePkHash(buyerKp.publicKey, sha256Node);
  const sellerPkHash = await computePkHash(sellerKp.publicKey, sha256Node);

  // Updatable Depth-10 ASP Tree (1,024 desks)
  const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  const bAspIdx = aspTree.insert(ops.aspLeaf(buyerDeskId, buyerPkHash)).index;
  const sAspIdx = aspTree.insert(ops.aspLeaf(sellerDeskId, sellerPkHash)).index;
  const aspRoot = aspTree.root();
  const bAspProof = aspTree.proof(bAspIdx);
  const sAspProof = aspTree.proof(sAspIdx);

  // Expected post-revocation ASP root if buyer (index 0) is revoked
  const aspTreeRevoked = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  aspTreeRevoked.insert(ops.aspLeaf(buyerDeskId, buyerPkHash));
  aspTreeRevoked.insert(ops.aspLeaf(sellerDeskId, sellerPkHash));
  aspTreeRevoked.update(bAspIdx, 0n);
  const revokedBuyerAspRoot = aspTreeRevoked.root();

  // Shielded Balances (Depth-10) using hiding salt_comm = H2(note_secret, note_nonce)
  const buyerOldQuote = 1_000_000_000n;
  const buyerOldBase = 0n;
  const buyerOldNoteSecret = 0x11112222333344445555666677778888n;
  const buyerOldNoteNonce = 101n;
  const buyerOldSaltComm = ops.saltCommitment(buyerOldNoteSecret, buyerOldNoteNonce);

  const sellerOldQuote = 0n;
  const sellerOldBase = 100_000_000n;
  const sellerOldNoteSecret = 0x99998888777766665555444433332222n;
  const sellerOldNoteNonce = 202n;
  const sellerOldSaltComm = ops.saltCommitment(sellerOldNoteSecret, sellerOldNoteNonce);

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

  const mockOracleRawPrice = 11_834_319n;
  const proofMinPrice = 81_000_000n;
  const proofMaxPrice = 88_000_000n;

  const epochId = 1n;
  const buyerLimitPrice = 85_500_000n;
  const sellerLimitPrice = 83_500_000n;
  const priceSum = buyerLimitPrice + sellerLimitPrice;
  const execPrice = priceSum / 2n; // exact midpoint = 84_500_000
  const midRem = priceSum % 2n; // 0

  const buyerSize = 50_000_000n;
  const sellerSize = 60_000_000n;
  const fillSize = buyerSize <= sellerSize ? buyerSize : sellerSize; // 50_000_000
  const rawProd = fillSize * execPrice;
  const notional = rawProd / PRICE_SCALE;
  const notionalRem = rawProd % PRICE_SCALE;

  const buyerBodySalt = 0x1010101010101010n;
  const sellerBodySalt = 0x2020202020202020n;
  const buyerCancelSecret = 0x3030303030303030n;
  const sellerCancelSecret = 0x4040404040404040n;

  const buyerQuoteBody = ops.quoteBodyCommitment(
    0n,
    buyerLimitPrice,
    buyerSize,
    buyerBodySalt,
    buyerCancelSecret,
    epochId
  );
  const sellerQuoteBody = ops.quoteBodyCommitment(
    1n,
    sellerLimitPrice,
    sellerSize,
    sellerBodySalt,
    sellerCancelSecret,
    epochId
  );
  const buyerQuoteComm = ops.boundQuoteCommitment(buyerDeskId, epochId, buyerQuoteBody);
  const sellerQuoteComm = ops.boundQuoteCommitment(sellerDeskId, epochId, sellerQuoteBody);

  // Per-Epoch Depth-6 Quote Tree (64 quotes/epoch)
  const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const bQIdx = quoteTree.insert(buyerQuoteComm).index;
  const sQIdx = quoteTree.insert(sellerQuoteComm).index;
  const quoteRoot = quoteTree.root();
  const bQProof = quoteTree.proof(bQIdx);
  const sQProof = quoteTree.proof(sQIdx);

  const buyerQuoteNullifier = ops.quoteNullifier(buyerQuoteComm, buyerCancelSecret);
  const sellerQuoteNullifier = ops.quoteNullifier(sellerQuoteComm, sellerCancelSecret);

  // Unlinkable note-bound nullifiers (using note_secret, NOT salt_comm)
  const buyerNullifier = ops.noteNullifier(buyerDeskId, buyerOldNoteSecret, bOldNote);
  const sellerNullifier = ops.noteNullifier(sellerDeskId, sellerOldNoteSecret, sOldNote);

  // Deterministic post-trade secrets & salt commitments (nonce = 1)
  const buyerNewNoteSecret = ops.deriveNextNoteSecret(buyerOldNoteSecret, buyerBodySalt);
  const sellerNewNoteSecret = ops.deriveNextNoteSecret(sellerOldNoteSecret, sellerBodySalt);
  const buyerNewSaltComm = ops.deriveNextSaltComm(buyerNewNoteSecret);
  const sellerNewSaltComm = ops.deriveNextSaltComm(sellerNewNoteSecret);

  const buyerNewQuote = buyerOldQuote - notional;
  const buyerNewBase = buyerOldBase + fillSize;
  const sellerNewQuote = sellerOldQuote + notional;
  const sellerNewBase = sellerOldBase - fillSize;

  const newBuyerNote = ops.noteCommitment(buyerDeskId, buyerNewQuote, buyerNewBase, buyerNewSaltComm);
  const newSellerNote = ops.noteCommitment(
    sellerDeskId,
    sellerNewQuote,
    sellerNewBase,
    sellerNewSaltComm
  );

  const toStr = (v) => BigInt(v).toString();
  const circuitInput = {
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
    buyer_old_note_secret: toStr(buyerOldNoteSecret),
    buyer_old_note_nonce: toStr(buyerOldNoteNonce),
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
    seller_old_note_secret: toStr(sellerOldNoteSecret),
    seller_old_note_nonce: toStr(sellerOldNoteNonce),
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

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    circuitInput,
    WASM_PATH,
    ZKEY_PATH
  );
  const ok = await snarkjs.groth16.verify(vk, publicSignals, proof);
  if (!ok) throw new Error('Golden v3 proof failed verification!');

  const newBuyerIdx = balTree.insert(newBuyerNote).index;
  const newSellerIdx = balTree.insert(newSellerNote).index;
  const postSettleBalRoot = balTree.root();
  const buyerWithdrawProof = balTree.proof(newBuyerIdx);

  const fixture = {
    version: 3,
    mockOracleRawPrice: mockOracleRawPrice.toString(),
    epochId: Number(epochId),
    postTradeNoteNonce: Number(POST_TRADE_NOTE_NONCE),
    buyer: {
      deskId: Number(buyerDeskId),
      seedHex: toHex(buyerSeed),
      pkHex: toHex(buyerKp.publicKey),
      pkHashHex: u256Hex(buyerPkHash),
      depositQuote: Number(buyerOldQuote),
      oldNoteSecretHex: u256Hex(buyerOldNoteSecret),
      oldNoteNonceHex: u256Hex(buyerOldNoteNonce),
      oldSaltCommHex: u256Hex(buyerOldSaltComm),
      oldNoteCommHex: u256Hex(bOldNote),
      newNoteSecretHex: u256Hex(buyerNewNoteSecret),
      newNoteNonceHex: u256Hex(POST_TRADE_NOTE_NONCE),
      newSaltCommHex: u256Hex(buyerNewSaltComm),
      bodySaltHex: u256Hex(buyerBodySalt),
      cancelSecretHex: u256Hex(buyerCancelSecret),
      quoteBodyCommHex: u256Hex(buyerQuoteBody),
      boundQuoteCommHex: u256Hex(buyerQuoteComm),
      quoteNullifierHex: u256Hex(buyerQuoteNullifier),
      nullifierHex: u256Hex(buyerNullifier),
      newNoteHex: u256Hex(newBuyerNote),
      newQuoteBal: Number(buyerNewQuote),
      newBaseBal: Number(buyerNewBase),
      withdrawPathHex: buyerWithdrawProof.pathElements.map(u256Hex),
      withdrawIndices: buyerWithdrawProof.pathIndices,
    },
    seller: {
      deskId: Number(sellerDeskId),
      seedHex: toHex(sellerSeed),
      pkHex: toHex(sellerKp.publicKey),
      pkHashHex: u256Hex(sellerPkHash),
      depositBase: Number(sellerOldBase),
      oldNoteSecretHex: u256Hex(sellerOldNoteSecret),
      oldNoteNonceHex: u256Hex(sellerOldNoteNonce),
      oldSaltCommHex: u256Hex(sellerOldSaltComm),
      oldNoteCommHex: u256Hex(sOldNote),
      newNoteSecretHex: u256Hex(sellerNewNoteSecret),
      newNoteNonceHex: u256Hex(POST_TRADE_NOTE_NONCE),
      newSaltCommHex: u256Hex(sellerNewSaltComm),
      bodySaltHex: u256Hex(sellerBodySalt),
      cancelSecretHex: u256Hex(sellerCancelSecret),
      quoteBodyCommHex: u256Hex(sellerQuoteBody),
      boundQuoteCommHex: u256Hex(sellerQuoteComm),
      quoteNullifierHex: u256Hex(sellerQuoteNullifier),
      nullifierHex: u256Hex(sellerNullifier),
      newNoteHex: u256Hex(newSellerNote),
      newQuoteBal: Number(sellerNewQuote),
      newBaseBal: Number(sellerNewBase),
    },
    roots: {
      aspRootHex: u256Hex(aspRoot),
      revokedBuyerAspRootHex: u256Hex(revokedBuyerAspRoot),
      quoteRootHex: u256Hex(quoteRoot),
      oldBalRootHex: u256Hex(oldBalRoot),
      postSettleBalRootHex: u256Hex(postSettleBalRoot),
      newBuyerIdx,
      newSellerIdx,
    },
    collar: {
      proofMinPrice: Number(proofMinPrice),
      proofMaxPrice: Number(proofMaxPrice),
    },
    vk: {
      alphaHex: toHex(encodeG1Bytes(vk.vk_alpha_1)),
      betaHex: toHex(encodeG2Bytes(vk.vk_beta_2)),
      gammaHex: toHex(encodeG2Bytes(vk.vk_gamma_2)),
      deltaHex: toHex(encodeG2Bytes(vk.vk_delta_2)),
      icHex: vk.IC.map((pt) => toHex(encodeG1Bytes(pt))),
    },
    proof: {
      aHex: toHex(encodeG1Bytes(proof.pi_a)),
      bHex: toHex(encodeG2Bytes(proof.pi_b)),
      cHex: toHex(encodeG1Bytes(proof.pi_c)),
    },
  };

  const outDir = path.join(ROOT_DIR, 'contracts', 'clearinghouse', 'tests');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'golden_fixture.json');
  fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2), 'utf8');
  console.log(`Wrote v3 hardened cross-language golden fixture to ${outPath}`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
