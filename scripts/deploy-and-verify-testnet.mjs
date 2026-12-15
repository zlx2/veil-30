import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  Address,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  hash as stellarHash,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import {
  ASP_TREE_DEPTH,
  BAL_TREE_DEPTH,
  CTX_QUOTE,
  CTX_WITHDRAW,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  buildCommitQuoteMessage,
  buildWithdrawMessage,
  computePkHash,
  createPoseidonOps,
  encodeG1Bytes,
  encodeG2Bytes,
} from '../shared/veil30-crypto.mjs';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const XLM_SAC_ID = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const USDC_SAC_ID = 'CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA';
const REDSTONE_ORACLE_ID = 'CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3';
const STELLAR_BIN = 'C:\\Users\\Luna\\.cargo\\bin\\stellar.exe';
const MIN_DEPOSIT = 10_000_000n; // 1.0 token minimum anti-DoS threshold
const TESTNET_MAX_ORACLE_AGE_SEC = 86_400n; // 24h Testnet relayer heartbeat tolerance (strict staleness still verified in Rust tests)

const NETWORK_ID = new Uint8Array(stellarHash(Buffer.from(Networks.TESTNET)));
const server = new rpc.Server(RPC_URL);

function scMapSorted(entries) {
  const sorted = [...entries].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return xdr.ScVal.scvMap(
    sorted.map(([k, v]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: v }))
  );
}

function encodeVkScVal(vk) {
  return scMapSorted([
    ['alpha', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(vk.vk_alpha_1)))],
    ['beta', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_beta_2)))],
    ['gamma', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_gamma_2)))],
    ['delta', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_delta_2)))],
    ['ic', xdr.ScVal.scvVec(vk.IC.map((pt) => xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(pt)))))],
  ]);
}

function encodeProofScVal(proof) {
  return scMapSorted([
    ['a', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(proof.pi_a)))],
    ['b', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(proof.pi_b)))],
    ['c', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(proof.pi_c)))],
  ]);
}

function encodeSettlementPublicInputsScVal(p) {
  return scMapSorted([
    ['asp_root', nativeToScVal(BigInt(p.asp_root), { type: 'u256' })],
    ['buyer_nullifier', nativeToScVal(BigInt(p.buyer_nullifier), { type: 'u256' })],
    ['buyer_quote_nullifier', nativeToScVal(BigInt(p.buyer_quote_nullifier), { type: 'u256' })],
    ['epoch_id', nativeToScVal(BigInt(p.epoch_id), { type: 'u64' })],
    ['new_buyer_note', nativeToScVal(BigInt(p.new_buyer_note), { type: 'u256' })],
    ['new_seller_note', nativeToScVal(BigInt(p.new_seller_note), { type: 'u256' })],
    ['old_bal_root', nativeToScVal(BigInt(p.old_bal_root), { type: 'u256' })],
    ['proof_max_price', nativeToScVal(BigInt(p.proof_max_price), { type: 'u64' })],
    ['proof_min_price', nativeToScVal(BigInt(p.proof_min_price), { type: 'u64' })],
    ['quote_root', nativeToScVal(BigInt(p.quote_root), { type: 'u256' })],
    ['seller_nullifier', nativeToScVal(BigInt(p.seller_nullifier), { type: 'u256' })],
    ['seller_quote_nullifier', nativeToScVal(BigInt(p.seller_quote_nullifier), { type: 'u256' })],
  ]);
}

function encodeMuxedContractAddress(contractId, deskIdBigInt) {
  const rawCid = StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(BigInt(deskIdBigInt));
  const wStr = StrKey.encodeMuxedContract(Buffer.concat([rawCid, idBuf]));
  return { wStr, scVal: Address.fromString(wStr).toScVal() };
}

function extractMetrics(sim) {
  const td = sim.transactionData?.build?.();
  let instructions = 0;
  let readBytes = 0;
  let writeBytes = 0;
  if (td) {
    const res = typeof td.resources === 'function' ? td.resources() : td.resources;
    if (res) {
      const getVal = (k) => (typeof res[k] === 'function' ? res[k]() : res[k]);
      instructions = Number(getVal('instructions') ?? 0);
      readBytes = Number(getVal('diskReadBytes') ?? getVal('readBytes') ?? 0);
      writeBytes = Number(getVal('writeBytes') ?? 0);
    }
  }
  return { instructions, readBytes, writeBytes, minResourceFee: sim.minResourceFee };
}

async function fundAccount(pubKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pubKey)}`);
  if (!res.ok) throw new Error(`Friendbot failed for ${pubKey}: ${res.status}`);
}

async function sendAndConfirm(signerKp, tx) {
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed: ${sim.error}`);
  }
  const metrics = extractMetrics(sim);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signerKp);
  const sendResp = await server.sendTransaction(prepared);
  if (sendResp.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendResp)}`);
  }
  let txResp;
  for (let i = 0; i < 45; i++) {
    txResp = await server.getTransaction(sendResp.hash);
    if (txResp.status !== rpc.Api.GetTransactionStatus.NOT_FOUND) break;
    await new Promise((r) => setTimeout(r, 1500));
  }
  if (!txResp || txResp.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Tx ${sendResp.hash} failed: ${txResp?.status}`);
  }
  return {
    hash: sendResp.hash,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendResp.hash}`,
    ledger: txResp.ledger,
    retval: txResp.returnValue ? scValToNative(txResp.returnValue) : null,
    metrics,
  };
}

async function invokeSend(signerKp, contractId, method, args) {
  const account = await server.getAccount(signerKp.publicKey());
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  return sendAndConfirm(signerKp, tx);
}

async function simulateRead(signerKp, contractId, method, args) {
  const account = await server.getAccount(signerKp.publicKey());
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read sim failed for ${method}: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function simulateExpectReject(signerKp, contractId, method, args) {
  const account = await server.getAccount(signerKp.publicKey());
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!rpc.Api.isSimulationError(sim)) {
    throw new Error(`SECURITY FAILURE: Expected rejection for ${method}, but it SUCCEEDED!`);
  }
  return sim.error;
}

function sha256Node(bytes) {
  return new Uint8Array(crypto.createHash('sha256').update(bytes).digest());
}

function randomFieldSalt() {
  const buf = crypto.randomBytes(31);
  let acc = 0n;
  for (const b of buf) acc = (acc << 8n) | BigInt(b);
  return acc === 0n ? 1n : acc;
}

async function main() {
  console.log('=== STEP 1: Deploying Hardened v2 tUSTB & Uploading Veil30Clearinghouse WASM ===');
  const tustbId = execFileSync(
    STELLAR_BIN,
    [
      'contract',
      'deploy',
      '--wasm',
      path.resolve('target/wasm32v1-none/release/veil30_tustb_token.wasm'),
      '--source-account',
      'veil30-deployer',
      '--network',
      'testnet',
      '--alias',
      'veil30_tustb_v2',
    ],
    { encoding: 'utf8' }
  ).trim();
  console.log(`Deployed tUSTB Token (with TTL & SEP-41 events): ${tustbId}`);

  const clearinghouseWasmHash = execFileSync(
    STELLAR_BIN,
    [
      'contract',
      'upload',
      '--wasm',
      path.resolve('target/wasm32v1-none/release/veil30_clearinghouse.wasm'),
      '--source-account',
      'veil30-deployer',
      '--network',
      'testnet',
    ],
    { encoding: 'utf8' }
  ).trim();
  console.log(`Uploaded Hardened Veil30Clearinghouse WASM Hash: ${clearinghouseWasmHash}`);

  console.log('\n=== STEP 2: Parallel Friendbot Funding + Atomic __constructor + tUSTB Mint ===');
  const sessionKp = Keypair.random();
  const betaKp = Keypair.random();
  await Promise.all([fundAccount(sessionKp.publicKey()), fundAccount(betaKp.publicKey())]);

  const buildDir = path.resolve('circuits/build/dark_rfq');
  const wasmPath = path.join(buildDir, 'DarkRFQSettle_js/DarkRFQSettle.wasm');
  const zkeyPath = path.join(buildDir, 'DarkRFQSettle_final.zkey');
  const vkJson = JSON.parse(fs.readFileSync(path.join(buildDir, 'verification_key.json'), 'utf8'));
  const poseidon = await buildPoseidon();
  const ops = createPoseidonOps(poseidon);

  const account = await server.getAccount(sessionKp.publicKey());
  const deployTx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.createCustomContract({
        address: Address.fromString(sessionKp.publicKey()),
        wasmHash: Buffer.from(clearinghouseWasmHash, 'hex'),
        salt: crypto.randomBytes(32),
        constructorArgs: [
          Address.fromString(sessionKp.publicKey()).toScVal(),
          Address.fromString(XLM_SAC_ID).toScVal(),
          Address.fromString(tustbId).toScVal(),
          Address.fromString(REDSTONE_ORACLE_ID).toScVal(),
          nativeToScVal('XLM', { type: 'string' }),
          nativeToScVal(0, { type: 'u32' }), // OraclePriceMode::InverseUsd
          nativeToScVal(500, { type: 'u32' }), // ±5.00%
          nativeToScVal(TESTNET_MAX_ORACLE_AGE_SEC, { type: 'u64' }),
          nativeToScVal(MIN_DEPOSIT, { type: 'i128' }),
          encodeVkScVal(vkJson),
        ],
      })
    )
    .setTimeout(60)
    .build();

  // Wave 1 IN PARALLEL: deploy clearinghouse + mint demo tUSTB to Desk Beta!
  const [deployRes, mintTx] = await Promise.all([
    sendAndConfirm(sessionKp, deployTx),
    invokeSend(betaKp, tustbId, 'faucet_mint', [
      Address.fromString(betaKp.publicKey()).toScVal(),
      nativeToScVal(500_000_000n, { type: 'i128' }),
    ]),
  ]);
  const clearinghouseId = String(deployRes.retval);
  console.log(`Atomic __constructor Deploy PASS: ${clearinghouseId}`, deployRes.explorerUrl, deployRes.metrics);
  console.log('tUSTB faucet_mint (parallel) PASS:', mintTx.explorerUrl);

  // Wave 2 (1 single tx!): bootstrap_session registers Desk Alpha + Desk Beta + opens Epoch #1!
  console.log('\n=== STEP 3: Single-Tx Batch Onboarding (Desk Alpha + Beta + Epoch #1) ===');
  const deskAlphaId = 1001n;
  const deskBetaId = 2002n;
  const alphaPq = ml_dsa65.keygen();
  const betaPq = ml_dsa65.keygen();
  const alphaPkHash = await computePkHash(alphaPq.publicKey, sha256Node);
  const betaPkHash = await computePkHash(betaPq.publicKey, sha256Node);

  const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  const alphaAspIdx = aspTree.insert(ops.aspLeaf(deskAlphaId, alphaPkHash)).index;
  const betaAspIdx = aspTree.insert(ops.aspLeaf(deskBetaId, betaPkHash)).index;

  const epochId = 1n;
  // Long-lived reference epoch (180 days) so judges can run live read-only Attack Lab simulations any time.
  const deadlineTs = BigInt(Math.floor(Date.now() / 1000) + 180 * 86_400);
  const desksScVal = xdr.ScVal.scvVec([
    scMapSorted([
      ['desk_id', nativeToScVal(deskAlphaId, { type: 'u64' })],
      ['ml_dsa_pk', xdr.ScVal.scvBytes(Buffer.from(alphaPq.publicKey))],
    ]),
    scMapSorted([
      ['desk_id', nativeToScVal(deskBetaId, { type: 'u64' })],
      ['ml_dsa_pk', xdr.ScVal.scvBytes(Buffer.from(betaPq.publicKey))],
    ]),
  ]);
  const bootstrapTx = await invokeSend(sessionKp, clearinghouseId, 'bootstrap_session', [
    desksScVal,
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deadlineTs, { type: 'u64' }),
  ]);
  if (BigInt(bootstrapTx.retval[1].new_asp_root) !== aspTree.root()) {
    throw new Error(`ASP root mismatch! on-chain=${bootstrapTx.retval[1].new_asp_root}, local=${aspTree.root()}`);
  }
  console.log('bootstrap_session (2 desks + Epoch #1) PASS:', bootstrapTx.explorerUrl, bootstrapTx.metrics);

  // Wave 3: CAP-84 W... Deposits (sequential because Soroban footprints bind BalRootHistory(idx) & KnownBalRoot(root))
  console.log('\n=== STEP 4: CAP-84 W... Muxed Deposits (100 XLM + 10 tUSTB) ===');
  const alphaW = encodeMuxedContractAddress(clearinghouseId, deskAlphaId);
  const betaW = encodeMuxedContractAddress(clearinghouseId, deskBetaId);
  const alphaOldQuote = 1_000_000_000n;
  const betaOldBase = 100_000_000n;
  const alphaOldSalt = randomFieldSalt();
  const betaOldSalt = randomFieldSalt();

  const balTree = new PoseidonMerkleTree(BAL_TREE_DEPTH, ops.hash2);
  const alphaOldNote = ops.noteCommitment(deskAlphaId, alphaOldQuote, 0n, alphaOldSalt);
  const betaOldNote = ops.noteCommitment(deskBetaId, 0n, betaOldBase, betaOldSalt);

  const depAlphaTx = await invokeSend(sessionKp, clearinghouseId, 'deposit_margin', [
    Address.fromString(sessionKp.publicKey()).toScVal(),
    alphaW.scVal,
    nativeToScVal(false, { type: 'bool' }),
    nativeToScVal(alphaOldQuote, { type: 'i128' }),
    nativeToScVal(alphaOldSalt, { type: 'u256' }),
  ]);
  const depBetaTx = await invokeSend(betaKp, clearinghouseId, 'deposit_margin', [
    Address.fromString(betaKp.publicKey()).toScVal(),
    betaW.scVal,
    nativeToScVal(true, { type: 'bool' }),
    nativeToScVal(betaOldBase, { type: 'i128' }),
    nativeToScVal(betaOldSalt, { type: 'u256' }),
  ]);

  const alphaBalIdx = balTree.insert(alphaOldNote).index;
  const betaBalIdx = balTree.insert(betaOldNote).index;
  if (BigInt(depBetaTx.retval.new_bal_root) !== balTree.root()) {
    throw new Error(`Balance root mismatch! on-chain=${depBetaTx.retval.new_bal_root}, local=${balTree.root()}`);
  }
  console.log(`deposit_margin Alpha (idx=${alphaBalIdx}) & Beta (idx=${betaBalIdx}) PASS:`, depBetaTx.explorerUrl, depBetaTx.metrics);

  // Read live RedStone collar & commit unlinkable quotes into Depth-4 Quote Tree
  console.log('\n=== STEP 5: Live RedStone Collar & Unlinkable ML-DSA-65 Quote Tree ===');
  const liveCollar = await simulateRead(sessionKp, clearinghouseId, 'get_live_collar', []);
  const fairPrice = BigInt(liveCollar.fair_price);
  const liveMin = BigInt(liveCollar.min_price);
  const liveMax = BigInt(liveCollar.max_price);
  const proofMinPrice = (fairPrice * 9650n) / 10000n;
  const proofMaxPrice = (fairPrice * 10350n) / 10000n;
  const buyerLimitPrice = (fairPrice * 10150n) / 10000n;
  const sellerLimitPrice = (fairPrice * 9850n) / 10000n;
  const execPrice = fairPrice;
  const fillSize = 50_000_000n; // 5.00 tUSTB
  const rawProd = fillSize * execPrice;
  const notional = rawProd / PRICE_SCALE;
  const notionalRem = rawProd % PRICE_SCALE;

  const buyerQuoteSalt = randomFieldSalt();
  const sellerQuoteSalt = randomFieldSalt();
  const buyerQuoteBody = ops.quoteBodyCommitment(0n, buyerLimitPrice, fillSize, buyerQuoteSalt, epochId);
  const sellerQuoteBody = ops.quoteBodyCommitment(1n, sellerLimitPrice, fillSize, sellerQuoteSalt, epochId);
  const buyerQuoteComm = ops.boundQuoteCommitment(deskAlphaId, buyerQuoteBody);
  const sellerQuoteComm = ops.boundQuoteCommitment(deskBetaId, sellerQuoteBody);

  const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const buyerQuoteNullifier = ops.quoteNullifier(buyerQuoteComm, buyerQuoteSalt);
  const sellerQuoteNullifier = ops.quoteNullifier(sellerQuoteComm, sellerQuoteSalt);

  const enc = new TextEncoder();
  const bQuoteMsg = buildCommitQuoteMessage(NETWORK_ID, clearinghouseId, epochId, deskAlphaId, buyerQuoteBody);
  const sQuoteMsg = buildCommitQuoteMessage(NETWORK_ID, clearinghouseId, epochId, deskBetaId, sellerQuoteBody);
  const bQuoteSig = ml_dsa65.sign(bQuoteMsg, alphaPq.secretKey, { context: enc.encode(CTX_QUOTE) });
  const sQuoteSig = ml_dsa65.sign(sQuoteMsg, betaPq.secretKey, { context: enc.encode(CTX_QUOTE) });

  // Commit sealed quotes sequentially (Soroban footprints bind QuoteRootHistory(idx) & KnownQuoteRoot(root))
  const commitAlphaTx = await invokeSend(sessionKp, clearinghouseId, 'commit_quote', [
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(buyerQuoteBody, { type: 'u256' }),
    xdr.ScVal.scvBytes(Buffer.from(bQuoteSig)),
  ]);
  const commitBetaTx = await invokeSend(betaKp, clearinghouseId, 'commit_quote', [
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deskBetaId, { type: 'u64' }),
    nativeToScVal(sellerQuoteBody, { type: 'u256' }),
    xdr.ScVal.scvBytes(Buffer.from(sQuoteSig)),
  ]);

  const buyerQuoteIdx = quoteTree.insert(buyerQuoteComm).index;
  const sellerQuoteIdx = quoteTree.insert(sellerQuoteComm).index;
  const quoteRoot = quoteTree.root();
  if (BigInt(commitBetaTx.retval.new_quote_root) !== quoteRoot) {
    throw new Error('Quote Merkle root mismatch!');
  }
  console.log(`commit_quote Alpha (idx=${buyerQuoteIdx}) & Beta (idx=${sellerQuoteIdx}) PASS:`, commitBetaTx.explorerUrl, commitBetaTx.metrics);

  // Deterministic post-trade salts & note-bound nullifiers
  const alphaNewSalt = ops.deriveNextNoteSalt(alphaOldSalt, buyerQuoteSalt);
  const betaNewSalt = ops.deriveNextNoteSalt(betaOldSalt, sellerQuoteSalt);
  const buyerNullifier = ops.noteNullifier(deskAlphaId, alphaOldSalt, alphaOldNote);
  const sellerNullifier = ops.noteNullifier(deskBetaId, betaOldSalt, betaOldNote);

  const buyerNewQuote = alphaOldQuote - notional;
  const buyerNewBase = fillSize;
  const sellerNewQuote = notional;
  const sellerNewBase = betaOldBase - fillSize;
  const newBuyerNote = ops.noteCommitment(deskAlphaId, buyerNewQuote, buyerNewBase, alphaNewSalt);
  const newSellerNote = ops.noteCommitment(deskBetaId, sellerNewQuote, sellerNewBase, betaNewSalt);

  const bAspProof = aspTree.proof(alphaAspIdx);
  const sAspProof = aspTree.proof(betaAspIdx);
  const bBalProof = balTree.proof(alphaBalIdx);
  const sBalProof = balTree.proof(betaBalIdx);
  const bQProof = quoteTree.proof(buyerQuoteIdx);
  const sQProof = quoteTree.proof(sellerQuoteIdx);
  const oldBalRoot = balTree.root();
  const aspRoot = aspTree.root();

  const toStr = (v) => BigInt(v).toString();
  const circuitInput = {
    old_bal_root: toStr(oldBalRoot),
    asp_root: toStr(aspRoot),
    quote_root: toStr(quoteRoot),
    epoch_id: toStr(epochId),
    buyer_quote_nullifier: toStr(buyerQuoteNullifier),
    seller_quote_nullifier: toStr(sellerQuoteNullifier),
    oracle_min_price: toStr(proofMinPrice),
    oracle_max_price: toStr(proofMaxPrice),
    buyer_nullifier: toStr(buyerNullifier),
    seller_nullifier: toStr(sellerNullifier),
    new_buyer_note: toStr(newBuyerNote),
    new_seller_note: toStr(newSellerNote),

    buyer_desk_id: toStr(deskAlphaId),
    buyer_pk_hash: toStr(alphaPkHash),
    buyer_limit_price: toStr(buyerLimitPrice),
    buyer_size: toStr(fillSize),
    buyer_quote_salt: toStr(buyerQuoteSalt),
    buyer_old_quote_bal: toStr(alphaOldQuote),
    buyer_old_base_bal: '0',
    buyer_old_note_salt: toStr(alphaOldSalt),
    buyer_bal_path: bBalProof.pathElements.map(toStr),
    buyer_bal_indices: bBalProof.pathIndices.map((x) => x.toString()),
    buyer_asp_path: bAspProof.pathElements.map(toStr),
    buyer_asp_indices: bAspProof.pathIndices.map((x) => x.toString()),
    buyer_quote_path: bQProof.pathElements.map(toStr),
    buyer_quote_indices: bQProof.pathIndices.map((x) => x.toString()),

    seller_desk_id: toStr(deskBetaId),
    seller_pk_hash: toStr(betaPkHash),
    seller_limit_price: toStr(sellerLimitPrice),
    seller_size: toStr(fillSize),
    seller_quote_salt: toStr(sellerQuoteSalt),
    seller_old_quote_bal: '0',
    seller_old_base_bal: toStr(betaOldBase),
    seller_old_note_salt: toStr(betaOldSalt),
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

  console.log('\n=== STEP 6: Generating Unlinkable 12-Input Groth16 Proof & Running Live Attacks ===');
  const tProve0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
  const proveMs = Math.round(performance.now() - tProve0);
  console.log(`Generated v2 DarkRFQSettle Groth16 proof in ${proveMs}ms`);

  const pubInputsObj = {
    old_bal_root: oldBalRoot,
    asp_root: aspRoot,
    quote_root: quoteRoot,
    epoch_id: epochId,
    buyer_quote_nullifier: buyerQuoteNullifier,
    seller_quote_nullifier: sellerQuoteNullifier,
    proof_min_price: proofMinPrice,
    proof_max_price: proofMaxPrice,
    buyer_nullifier: buyerNullifier,
    seller_nullifier: sellerNullifier,
    new_buyer_note: newBuyerNote,
    new_seller_note: newSellerNote,
  };

  const attack1Err = await simulateExpectReject(sessionKp, clearinghouseId, 'settle_rfq', [
    encodeProofScVal(proof),
    encodeSettlementPublicInputsScVal({ ...pubInputsObj, new_buyer_note: newBuyerNote + 1n }),
  ]);
  const attack2Err = await simulateExpectReject(sessionKp, clearinghouseId, 'settle_rfq', [
    encodeProofScVal(proof),
    encodeSettlementPublicInputsScVal({ ...pubInputsObj, proof_max_price: (liveMax * 110n) / 100n }),
  ]);
  const forgedSig = new Uint8Array(bQuoteSig);
  forgedSig[123] ^= 0x01;
  const attack3Err = await simulateExpectReject(sessionKp, clearinghouseId, 'commit_quote', [
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(buyerQuoteBody + 1n, { type: 'u256' }),
    xdr.ScVal.scvBytes(Buffer.from(forgedSig)),
  ]);
  console.log('Attack 1 (Groth16 #29) REJECTED:', attack1Err);
  console.log('Attack 2 (Oracle Collar #28) REJECTED:', attack2Err);
  console.log('Attack 3 (ML-DSA-65 Crypto InvalidInput) REJECTED:', attack3Err);

  // Settle atomically!
  const settleTx = await invokeSend(sessionKp, clearinghouseId, 'settle_rfq', [
    encodeProofScVal(proof),
    encodeSettlementPublicInputsScVal(pubInputsObj),
  ]);
  console.log('settle_rfq (12-input UNLINKABLE) PASS:', settleTx.explorerUrl, settleTx.metrics);

  const newBuyerIdx = balTree.insert(newBuyerNote).index;
  const newSellerIdx = balTree.insert(newSellerNote).index;
  const postSettleBalRoot = balTree.root();
  if (BigInt(settleTx.retval.new_bal_root) !== postSettleBalRoot) {
    throw new Error('Post-settlement Balance Merkle root mismatch!');
  }

  const attack4Err = await simulateExpectReject(sessionKp, clearinghouseId, 'settle_rfq', [
    encodeProofScVal(proof),
    encodeSettlementPublicInputsScVal(pubInputsObj),
  ]);
  console.log('Attack 4 (Replay QuoteNullifierSpent #21) REJECTED:', attack4Err);

  // Post-Quantum ML-DSA-65 Withdrawal
  console.log('\n=== STEP 7: Post-Quantum ML-DSA-65 Withdrawal ===');
  const alphaWithdrawDest = Keypair.random();
  await fundAccount(alphaWithdrawDest.publicKey());
  const wProof = balTree.proof(newBuyerIdx);
  const wMsg = buildWithdrawMessage(
    NETWORK_ID,
    clearinghouseId,
    alphaWithdrawDest.publicKey(),
    deskAlphaId,
    buyerNewQuote,
    buyerNewBase,
    alphaNewSalt
  );
  const wSig = ml_dsa65.sign(wMsg, alphaPq.secretKey, { context: enc.encode(CTX_WITHDRAW) });
  const withdrawTx = await invokeSend(sessionKp, clearinghouseId, 'withdraw_margin', [
    Address.fromString(alphaWithdrawDest.publicKey()).toScVal(),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(buyerNewQuote, { type: 'i128' }),
    nativeToScVal(buyerNewBase, { type: 'i128' }),
    nativeToScVal(alphaNewSalt, { type: 'u256' }),
    xdr.ScVal.scvVec(wProof.pathElements.map((x) => nativeToScVal(x, { type: 'u256' }))),
    xdr.ScVal.scvVec(wProof.pathIndices.map((x) => nativeToScVal(x, { type: 'u32' }))),
    xdr.ScVal.scvBytes(Buffer.from(wSig)),
  ]);
  console.log('withdraw_margin PASS:', withdrawTx.explorerUrl, withdrawTx.metrics);

  const attack4bErr = await simulateExpectReject(sessionKp, clearinghouseId, 'withdraw_margin', [
    Address.fromString(alphaWithdrawDest.publicKey()).toScVal(),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(buyerNewQuote, { type: 'i128' }),
    nativeToScVal(buyerNewBase, { type: 'i128' }),
    nativeToScVal(alphaNewSalt, { type: 'u256' }),
    xdr.ScVal.scvVec(wProof.pathElements.map((x) => nativeToScVal(x, { type: 'u256' }))),
    xdr.ScVal.scvVec(wProof.pathIndices.map((x) => nativeToScVal(x, { type: 'u32' }))),
    xdr.ScVal.scvBytes(Buffer.from(wSig)),
  ]);
  console.log('Attack 4b (Double-Withdrawal NullifierAlreadySpent #24) REJECTED:', attack4bErr);

  const deliveredTustb = await simulateRead(sessionKp, tustbId, 'balance', [
    Address.fromString(alphaWithdrawDest.publicKey()).toScVal(),
  ]);
  if (BigInt(deliveredTustb) !== buyerNewBase) {
    throw new Error(`Expected ${buyerNewBase} tUSTB delivered, got ${deliveredTustb}`);
  }

  const deployment = {
    network: 'testnet',
    networkPassphrase: Networks.TESTNET,
    rpcUrl: RPC_URL,
    friendbotUrl: FRIENDBOT_URL,
    tustbTokenId: tustbId,
    xlmSacId: XLM_SAC_ID,
    usdcSacId: USDC_SAC_ID,
    redstoneOracleId: REDSTONE_ORACLE_ID,
    clearinghouseWasmHash,
    referenceClearinghouseId: clearinghouseId,
    minDepositAmount: MIN_DEPOSIT.toString(),
    maxOracleAgeSec: TESTNET_MAX_ORACLE_AGE_SEC.toString(),
    deployedAt: new Date().toISOString(),
    referenceTransactions: {
      deploy: deployRes.hash,
      bootstrapSession: bootstrapTx.hash,
      depositAlpha: depAlphaTx.hash,
      depositBeta: depBetaTx.hash,
      commitQuoteAlpha: commitAlphaTx.hash,
      commitQuoteBeta: commitBetaTx.hash,
      settleRfq: settleTx.hash,
      withdrawAlpha: withdrawTx.hash,
    },
    telemetry: {
      proveMs,
      settleCpuInstructions: settleTx.metrics.instructions,
      withdrawCpuInstructions: withdrawTx.metrics.instructions,
      commitQuoteCpuInstructions: commitAlphaTx.metrics.instructions,
      depositCpuInstructions: depAlphaTx.metrics.instructions,
    },
    attackProofs: {
      attack1_tamperedBalance: attack1Err,
      attack2_oracleCollar: attack2Err,
      attack3_forgedMlDsa65: attack3Err,
      attack4_settlementReplay: attack4Err,
      attack4b_doubleWithdraw: attack4bErr,
    },
  };

  const receipt = {
    schema: 'veil30-settlement-receipt-v2',
    generatedAt: new Date().toISOString(),
    network: 'testnet',
    rpcUrl: RPC_URL,
    clearinghouseId,
    tustbTokenId: tustbId,
    xlmSacId: XLM_SAC_ID,
    redstoneOracleId: REDSTONE_ORACLE_ID,
    epochId: epochId.toString(),
    postSettleBalRoot: postSettleBalRoot.toString(),
    deskAlpha: {
      deskId: deskAlphaId.toString(),
      muxedDepositAddress: alphaW.wStr,
      mlDsa65PublicKeyBytes: alphaPq.publicKey.length,
      pkHash: alphaPkHash.toString(),
      withdrawDestination: alphaWithdrawDest.publicKey(),
    },
    deskBeta: {
      deskId: deskBetaId.toString(),
      muxedDepositAddress: betaW.wStr,
      mlDsa65PublicKeyBytes: betaPq.publicKey.length,
      pkHash: betaPkHash.toString(),
    },
    oracleSnapshot: {
      feedId: 'XLM',
      rawUsd8Dec: liveCollar.raw_oracle_price.toString(),
      fairXlmPerTustb7Dec: fairPrice.toString(),
      liveCollarMin7Dec: liveMin.toString(),
      liveCollarMax7Dec: liveMax.toString(),
      proofCollarMin7Dec: proofMinPrice.toString(),
      proofCollarMax7Dec: proofMaxPrice.toString(),
    },
    proof,
    publicSignals,
    transactions: deployment.referenceTransactions,
    telemetry: deployment.telemetry,
    attackProofs: deployment.attackProofs,
  };

  fs.mkdirSync(path.resolve('web/src/config'), { recursive: true });
  fs.writeFileSync(
    path.resolve('web/src/config/testnet-deployment.json'),
    JSON.stringify(deployment, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.resolve('web/src/config/reference-receipt.json'),
    JSON.stringify(receipt, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.resolve('scripts/reference-receipt.json'),
    JSON.stringify(receipt, null, 2),
    'utf8'
  );
  console.log('\n=== V2 HARDENED PRODUCTION DEPLOYMENT & TESTNET E2E VERIFICATION 100% GREEN! ===');
  process.exit(0);
}

main().catch((err) => {
  console.error('\nV2 TESTNET DEPLOYMENT FAILED:', err);
  process.exit(1);
});
