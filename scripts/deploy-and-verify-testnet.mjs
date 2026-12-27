import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  Account,
  Address,
  Contract,
  Keypair,
  MuxedAccount,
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
  CTX_CANCEL,
  CTX_QUOTE,
  CTX_WITHDRAW,
  POST_TRADE_NOTE_NONCE,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  buildCancelQuoteMessage,
  buildCommitQuoteMessage,
  buildWithdrawMessage,
  computePkHash,
  createPoseidonOps,
  encodeG1Bytes,
  encodeG2Bytes,
} from '../shared/veil30-crypto.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const RPC_URL = process.env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const XLM_SAC_ID = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const USDC_SAC_ID = 'CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA';
const REDSTONE_ORACLE_ID = 'CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3';
const STELLAR_BIN = process.env.STELLAR_BIN || 'stellar';
const STELLAR_SOURCE = process.env.STELLAR_SOURCE || 'veil30-deployer';

const MIN_DEPOSIT = 10_000_000n; // 1.0 token minimum anti-DoS threshold
const TESTNET_MAX_ORACLE_AGE_SEC = 86_400n; // 24h Testnet relayer heartbeat tolerance

const NETWORK_ID = new Uint8Array(stellarHash(Buffer.from(Networks.TESTNET)));
const server = new rpc.Server(RPC_URL);

function resolveZkArtifact(buildRel, pubName) {
  const buildPath = path.join(ROOT_DIR, 'circuits', 'build', 'dark_rfq', buildRel);
  if (fs.existsSync(buildPath)) return buildPath;
  const pubPath = path.join(ROOT_DIR, 'web', 'public', 'zk', pubName);
  if (fs.existsSync(pubPath)) return pubPath;
  throw new Error(`Missing ZK artifact: checked ${buildPath} and ${pubPath}`);
}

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

function encodeMuxedAccountAddress(pubKeyStr, muxedIdBigInt) {
  const m = new MuxedAccount(new Account(pubKeyStr, '0'), BigInt(muxedIdBigInt).toString());
  const mStr = m.accountId();
  return { mStr, scVal: Address.fromString(mStr).toScVal() };
}

/**
 * Encrypts a compact settlement recovery memo (<= 96 bytes: 12B nonce || ciphertext || 16B GCM tag)
 * using AES-256-GCM keyed by SHA-256(deskNoteSecret || tag).
 */
function encryptSettlementMemo(secretSeedHex, payloadObj) {
  const key = crypto.createHash('sha256').update(secretSeedHex).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const packed = Buffer.concat([iv, ct, tag]);
  if (packed.length > 96) {
    throw new Error(`Encrypted memo exceeded 96 bytes (got ${packed.length})`);
  }
  return packed;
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

async function simulateExpectReject(signerKp, contractId, method, args, mustContain) {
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
  if (mustContain && !String(sim.error).includes(mustContain)) {
    throw new Error(
      `Expected ${method} rejection containing "${mustContain}", got: ${sim.error}`
    );
  }
  return sim.error;
}

function sha256Node(bytes) {
  return new Uint8Array(crypto.createHash('sha256').update(bytes).digest());
}

function randomFieldElement() {
  const buf = crypto.randomBytes(31);
  let acc = 0n;
  for (const b of buf) acc = (acc << 8n) | BigInt(b);
  return acc === 0n ? 1n : acc;
}

async function main() {
  console.log('=== STEP 1: Uploading Optimized v3 WASMs & Deploying tUSTB Token ===');
  const tustbWasmPath = path.join(ROOT_DIR, 'target', 'wasm32v1-none', 'release', 'veil30_tustb_token.wasm');
  const clearinghouseWasmPath = path.join(
    ROOT_DIR,
    'target',
    'wasm32v1-none',
    'release',
    'veil30_clearinghouse.wasm'
  );

  const tustbWasmHash = execFileSync(
    STELLAR_BIN,
    [
      'contract',
      'upload',
      '--wasm',
      tustbWasmPath,
      '--source-account',
      STELLAR_SOURCE,
      '--network',
      'testnet',
    ],
    { encoding: 'utf8' }
  ).trim();
  console.log(`Uploaded v3 tUSTB WASM Hash         : ${tustbWasmHash}`);

  const tustbId = execFileSync(
    STELLAR_BIN,
    [
      'contract',
      'deploy',
      '--wasm-hash',
      tustbWasmHash,
      '--source-account',
      STELLAR_SOURCE,
      '--network',
      'testnet',
      '--alias',
      'veil30_tustb_v3',
    ],
    { encoding: 'utf8' }
  ).trim();
  console.log(`Deployed v3 tUSTB Token             : ${tustbId}`);

  const clearinghouseWasmHash = execFileSync(
    STELLAR_BIN,
    [
      'contract',
      'upload',
      '--wasm',
      clearinghouseWasmPath,
      '--source-account',
      STELLAR_SOURCE,
      '--network',
      'testnet',
    ],
    { encoding: 'utf8' }
  ).trim();
  console.log(`Uploaded v3 Clearinghouse WASM Hash : ${clearinghouseWasmHash}`);

  console.log('\n=== STEP 2: Parallel Friendbot Funding + Atomic __constructor + tUSTB Mint ===');
  const sessionKp = Keypair.random();
  const betaKp = Keypair.random();
  await Promise.all([fundAccount(sessionKp.publicKey()), fundAccount(betaKp.publicKey())]);

  const wasmPath = resolveZkArtifact('DarkRFQSettle_js/DarkRFQSettle.wasm', 'DarkRFQSettle.wasm');
  const zkeyPath = resolveZkArtifact('DarkRFQSettle_final.zkey', 'DarkRFQSettle_final.zkey');
  const vkPath = resolveZkArtifact('verification_key.json', 'verification_key.json');
  const vkJson = JSON.parse(fs.readFileSync(vkPath, 'utf8'));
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
          nativeToScVal(500, { type: 'u32' }), // +/-5.00%
          nativeToScVal(TESTNET_MAX_ORACLE_AGE_SEC, { type: 'u64' }),
          nativeToScVal(MIN_DEPOSIT, { type: 'i128' }),
          encodeVkScVal(vkJson),
        ],
      })
    )
    .setTimeout(60)
    .build();

  const [deployRes, mintTx] = await Promise.all([
    sendAndConfirm(sessionKp, deployTx),
    invokeSend(betaKp, tustbId, 'faucet_mint', [
      Address.fromString(betaKp.publicKey()).toScVal(),
      nativeToScVal(500_000_000n, { type: 'i128' }),
    ]),
  ]);
  const clearinghouseId = String(deployRes.retval);
  console.log(`Atomic __constructor v3 Deploy PASS : ${clearinghouseId}`, deployRes.explorerUrl, deployRes.metrics);
  console.log('tUSTB faucet_mint (parallel) PASS   :', mintTx.explorerUrl);

  console.log('\n=== STEP 3: Single-Tx Batch Onboarding (Desk Alpha 1001 + Desk Beta 2002 + Epoch #1) ===');
  const deskAlphaId = 1001n;
  const deskBetaId = 2002n;
  const alphaPq = ml_dsa65.keygen();
  const betaPq = ml_dsa65.keygen();
  const alphaPkHash = await computePkHash(alphaPq.publicKey, sha256Node);
  const betaPkHash = await computePkHash(betaPq.publicKey, sha256Node);

  const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
  const alphaAspIdx = aspTree.insert(ops.aspLeaf(deskAlphaId, alphaPkHash)).index;
  const betaAspIdx = aspTree.insert(ops.aspLeaf(deskBetaId, betaPkHash)).index;
  const aspRoot = aspTree.root();

  const epochId = 1n;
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
  if (BigInt(bootstrapTx.retval[1].new_asp_root) !== aspRoot) {
    throw new Error(`ASP root mismatch! on-chain=${bootstrapTx.retval[1].new_asp_root}, local=${aspRoot}`);
  }
  console.log('bootstrap_session (Depth-10 ASP + Epoch #1) PASS:', bootstrapTx.explorerUrl, bootstrapTx.metrics);

  console.log('\n=== STEP 4: CAP-84 W... Unlinkable Deposits (salt_comm ONLY, NEVER note_secret!) ===');
  const alphaW = encodeMuxedContractAddress(clearinghouseId, deskAlphaId);
  const betaW = encodeMuxedContractAddress(clearinghouseId, deskBetaId);
  const alphaOldQuote = 1_000_000_000n; // 100 XLM
  const betaOldBase = 100_000_000n; // 10 tUSTB

  // True Deposit -> Settle Unlinkability: secret (note_secret, note_nonce) stays strictly off-chain!
  const alphaOldSecret = randomFieldElement();
  const alphaOldNonce = randomFieldElement();
  const alphaOldSaltComm = ops.saltCommitment(alphaOldSecret, alphaOldNonce);

  const betaOldSecret = randomFieldElement();
  const betaOldNonce = randomFieldElement();
  const betaOldSaltComm = ops.saltCommitment(betaOldSecret, betaOldNonce);

  const balTree = new PoseidonMerkleTree(BAL_TREE_DEPTH, ops.hash2);
  const alphaOldNote = ops.noteCommitment(deskAlphaId, alphaOldQuote, 0n, alphaOldSaltComm);
  const betaOldNote = ops.noteCommitment(deskBetaId, 0n, betaOldBase, betaOldSaltComm);

  const depAlphaTx = await invokeSend(sessionKp, clearinghouseId, 'deposit_margin', [
    Address.fromString(sessionKp.publicKey()).toScVal(),
    alphaW.scVal,
    nativeToScVal(false, { type: 'bool' }),
    nativeToScVal(alphaOldQuote, { type: 'i128' }),
    nativeToScVal(alphaOldSaltComm, { type: 'u256' }),
  ]);
  const depBetaTx = await invokeSend(betaKp, clearinghouseId, 'deposit_margin', [
    Address.fromString(betaKp.publicKey()).toScVal(),
    betaW.scVal,
    nativeToScVal(true, { type: 'bool' }),
    nativeToScVal(betaOldBase, { type: 'i128' }),
    nativeToScVal(betaOldSaltComm, { type: 'u256' }),
  ]);

  const alphaBalIdx = balTree.insert(alphaOldNote).index;
  const betaBalIdx = balTree.insert(betaOldNote).index;
  const oldBalRoot = balTree.root();
  if (BigInt(depBetaTx.retval.new_bal_root) !== oldBalRoot) {
    throw new Error(`Balance root mismatch! on-chain=${depBetaTx.retval.new_bal_root}, local=${oldBalRoot}`);
  }
  console.log(
    `deposit_margin Alpha (idx=${alphaBalIdx}) & Beta (idx=${betaBalIdx}) PASS:`,
    depAlphaTx.explorerUrl,
    depAlphaTx.metrics
  );

  console.log('\n=== STEP 5: Live RedStone Collar & Ownership/Epoch-Bound ML-DSA-65 Quotes ===');
  const liveCollar = await simulateRead(sessionKp, clearinghouseId, 'get_live_collar', []);
  const fairPrice = BigInt(liveCollar.fair_price);
  const liveMin = BigInt(liveCollar.min_price);
  const liveMax = BigInt(liveCollar.max_price);

  const proofMinPrice = (fairPrice * 9650n) / 10000n;
  const proofMaxPrice = (fairPrice * 10350n) / 10000n;
  const buyerLimitPrice = (fairPrice * 10150n) / 10000n;
  const sellerLimitPrice = (fairPrice * 9850n) / 10000n;
  const priceSum = buyerLimitPrice + sellerLimitPrice;
  const execPrice = priceSum / 2n; // Exact midpoint required by v3 circuit!
  const midRem = priceSum % 2n;

  const buyerSize = 50_000_000n; // 5.00 tUSTB
  const sellerSize = 60_000_000n; // 6.00 tUSTB
  const fillSize = buyerSize <= sellerSize ? buyerSize : sellerSize; // Exact min(b, s) = 5.00 tUSTB!
  const rawProd = fillSize * execPrice;
  const notional = rawProd / PRICE_SCALE;
  const notionalRem = rawProd % PRICE_SCALE;

  const buyerBodySalt = randomFieldElement();
  const sellerBodySalt = randomFieldElement();
  const buyerCancelSecret = randomFieldElement();
  const sellerCancelSecret = randomFieldElement();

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
  const buyerQuoteComm = ops.boundQuoteCommitment(deskAlphaId, epochId, buyerQuoteBody);
  const sellerQuoteComm = ops.boundQuoteCommitment(deskBetaId, epochId, sellerQuoteBody);

  const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
  const buyerQuoteNullifier = ops.quoteNullifier(buyerQuoteComm, buyerCancelSecret);
  const sellerQuoteNullifier = ops.quoteNullifier(sellerQuoteComm, sellerCancelSecret);

  const enc = new TextEncoder();
  const bQuoteMsg = buildCommitQuoteMessage(
    NETWORK_ID,
    clearinghouseId,
    epochId,
    deskAlphaId,
    buyerQuoteBody
  );
  const sQuoteMsg = buildCommitQuoteMessage(
    NETWORK_ID,
    clearinghouseId,
    epochId,
    deskBetaId,
    sellerQuoteBody
  );

  const tSign0 = performance.now();
  const bQuoteSig = ml_dsa65.sign(bQuoteMsg, alphaPq.secretKey, { context: enc.encode(CTX_QUOTE) });
  const mlDsaSignMs = Math.max(1, Math.round((performance.now() - tSign0) * 10) / 10);
  const sQuoteSig = ml_dsa65.sign(sQuoteMsg, betaPq.secretKey, { context: enc.encode(CTX_QUOTE) });
  console.log(`ML-DSA-65 pure FIPS-204 sign measured: ${mlDsaSignMs}ms (sig=${bQuoteSig.length}B)`);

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
    throw new Error(
      `Per-epoch Quote Merkle root mismatch! on-chain=${commitBetaTx.retval.new_quote_root}, local=${quoteRoot}`
    );
  }
  console.log(
    `commit_quote Alpha (idx=${buyerQuoteIdx}) & Beta (idx=${sellerQuoteIdx}) PASS:`,
    commitAlphaTx.explorerUrl,
    commitAlphaTx.metrics
  );

  // Unlinkable nullifiers & deterministic post-trade note secrets (nonce = 1)
  const buyerNullifier = ops.noteNullifier(deskAlphaId, alphaOldSecret, alphaOldNote);
  const sellerNullifier = ops.noteNullifier(deskBetaId, betaOldSecret, betaOldNote);

  const alphaNewSecret = ops.deriveNextNoteSecret(alphaOldSecret, buyerBodySalt);
  const betaNewSecret = ops.deriveNextNoteSecret(betaOldSecret, sellerBodySalt);
  const alphaNewSaltComm = ops.deriveNextSaltComm(alphaNewSecret);
  const betaNewSaltComm = ops.deriveNextSaltComm(betaNewSecret);

  const buyerNewQuote = alphaOldQuote - notional;
  const buyerNewBase = fillSize;
  const sellerNewQuote = notional;
  const sellerNewBase = betaOldBase - fillSize;
  const newBuyerNote = ops.noteCommitment(deskAlphaId, buyerNewQuote, buyerNewBase, alphaNewSaltComm);
  const newSellerNote = ops.noteCommitment(deskBetaId, sellerNewQuote, sellerNewBase, betaNewSaltComm);

  const bAspProof = aspTree.proof(alphaAspIdx);
  const sAspProof = aspTree.proof(betaAspIdx);
  const bBalProof = balTree.proof(alphaBalIdx);
  const sBalProof = balTree.proof(betaBalIdx);
  const bQProof = quoteTree.proof(buyerQuoteIdx);
  const sQProof = quoteTree.proof(sellerQuoteIdx);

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

    buyer_desk_id: toStr(deskAlphaId),
    buyer_pk_hash: toStr(alphaPkHash),
    buyer_limit_price: toStr(buyerLimitPrice),
    buyer_size: toStr(buyerSize),
    buyer_body_salt: toStr(buyerBodySalt),
    buyer_cancel_secret: toStr(buyerCancelSecret),
    buyer_old_quote_bal: toStr(alphaOldQuote),
    buyer_old_base_bal: '0',
    buyer_old_note_secret: toStr(alphaOldSecret),
    buyer_old_note_nonce: toStr(alphaOldNonce),
    buyer_bal_path: bBalProof.pathElements.map(toStr),
    buyer_bal_indices: bBalProof.pathIndices.map((x) => x.toString()),
    buyer_asp_path: bAspProof.pathElements.map(toStr),
    buyer_asp_indices: bAspProof.pathIndices.map((x) => x.toString()),
    buyer_quote_path: bQProof.pathElements.map(toStr),
    buyer_quote_indices: bQProof.pathIndices.map((x) => x.toString()),

    seller_desk_id: toStr(deskBetaId),
    seller_pk_hash: toStr(betaPkHash),
    seller_limit_price: toStr(sellerLimitPrice),
    seller_size: toStr(sellerSize),
    seller_body_salt: toStr(sellerBodySalt),
    seller_cancel_secret: toStr(sellerCancelSecret),
    seller_old_quote_bal: '0',
    seller_old_base_bal: toStr(betaOldBase),
    seller_old_note_secret: toStr(betaOldSecret),
    seller_old_note_nonce: toStr(betaOldNonce),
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

  console.log('\n=== STEP 6: Generating v3 22,145-Constraint Groth16 Proof & Live Adversarial VM Sims ===');
  const tProve0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
  const proveMs = Math.round(performance.now() - tProve0);
  console.log(`Generated v3 DarkRFQSettle Groth16 proof in ${proveMs}ms`);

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

  // Real AES-256-GCM encrypted settlement recovery memos keyed by old_note_secret (never disclosed on-chain, even after withdraw_margin)
  const buyerMemoBuf = encryptSettlementMemo(`VEIL30:MEMO:V3:${alphaOldSecret.toString(16)}`, {
    f: fillSize.toString(),
    p: execPrice.toString(),
    q: buyerNewQuote.toString(),
    b: buyerNewBase.toString(),
  });
  const sellerMemoBuf = encryptSettlementMemo(`VEIL30:MEMO:V3:${betaOldSecret.toString(16)}`, {
    f: fillSize.toString(),
    p: execPrice.toString(),
    q: sellerNewQuote.toString(),
    b: sellerNewBase.toString(),
  });
  console.log(`Encrypted AES-256-GCM settlement memos: buyer=${buyerMemoBuf.length}B, seller=${sellerMemoBuf.length}B`);

  // Live VM Attack #29: Tamper ONLY new_buyer_note on the real proof -> Error(Contract, #29)
  const attack1Err = await simulateExpectReject(
    sessionKp,
    clearinghouseId,
    'settle_rfq',
    [
      encodeProofScVal(proof),
      encodeSettlementPublicInputsScVal({ ...pubInputsObj, new_buyer_note: newBuyerNote + 1n }),
      xdr.ScVal.scvBytes(buyerMemoBuf),
      xdr.ScVal.scvBytes(sellerMemoBuf),
    ],
    'Error(Contract, #29)'
  );

  // Live VM Attack #28: Push proof_max_price +10% outside live RedStone collar -> Error(Contract, #28)
  const attack2Err = await simulateExpectReject(
    sessionKp,
    clearinghouseId,
    'settle_rfq',
    [
      encodeProofScVal(proof),
      encodeSettlementPublicInputsScVal({ ...pubInputsObj, proof_max_price: (liveMax * 110n) / 100n }),
      xdr.ScVal.scvBytes(buyerMemoBuf),
      xdr.ScVal.scvBytes(sellerMemoBuf),
    ],
    'Error(Contract, #28)'
  );

  // Live VM Attack CAP-87: Flip 1 bit of the REAL registered commitQuoteAlpha ML-DSA-65 signature!
  const forgedSig = new Uint8Array(bQuoteSig);
  forgedSig[123] ^= 0x01;
  const attack3Err = await simulateExpectReject(
    sessionKp,
    clearinghouseId,
    'commit_quote',
    [
      nativeToScVal(epochId, { type: 'u64' }),
      nativeToScVal(deskAlphaId, { type: 'u64' }),
      nativeToScVal(buyerQuoteBody, { type: 'u256' }),
      xdr.ScVal.scvBytes(Buffer.from(forgedSig)),
    ],
    'Error(Crypto, InvalidInput)'
  );

  console.log('Attack 1 (Groth16 #29) REJECTED               :', attack1Err);
  console.log('Attack 2 (Oracle Collar #28) REJECTED         :', attack2Err);
  console.log('Attack 3 (CAP-87 Real Sig 1-Bit Flip) REJECTED:', attack3Err);

  // Atomic unlinkable settlement!
  const settleTx = await invokeSend(sessionKp, clearinghouseId, 'settle_rfq', [
    encodeProofScVal(proof),
    encodeSettlementPublicInputsScVal(pubInputsObj),
    xdr.ScVal.scvBytes(buyerMemoBuf),
    xdr.ScVal.scvBytes(sellerMemoBuf),
  ]);
  console.log('settle_rfq (v3 12-input UNLINKABLE + memos) PASS:', settleTx.explorerUrl, settleTx.metrics);

  const newBuyerIdx = balTree.insert(newBuyerNote).index;
  const newSellerIdx = balTree.insert(newSellerNote).index;
  const postSettleBalRoot = balTree.root();
  if (BigInt(settleTx.retval.new_bal_root) !== postSettleBalRoot) {
    throw new Error('Post-settlement Balance Merkle root mismatch!');
  }

  // Live VM Attack #21: Replay spent settled proof/nullifiers -> Error(Contract, #21)
  const attack4Err = await simulateExpectReject(
    sessionKp,
    clearinghouseId,
    'settle_rfq',
    [
      encodeProofScVal(proof),
      encodeSettlementPublicInputsScVal(pubInputsObj),
      xdr.ScVal.scvBytes(buyerMemoBuf),
      xdr.ScVal.scvBytes(sellerMemoBuf),
    ],
    'Error(Contract, #21)'
  );
  console.log('Attack 4 (Replay QuoteNullifierSpent #21) REJECTED:', attack4Err);

  console.log('\n=== STEP 7: Two-Way CAP-84 MuxedAddress (M...) Post-Quantum Withdrawal ===');
  const alphaWithdrawDest = Keypair.random();
  await fundAccount(alphaWithdrawDest.publicKey());
  const alphaWithdrawMuxedId = 7777n;
  const alphaWithdrawM = encodeMuxedAccountAddress(
    alphaWithdrawDest.publicKey(),
    alphaWithdrawMuxedId
  );

  const wProof = balTree.proof(newBuyerIdx);
  const wMsg = buildWithdrawMessage(
    NETWORK_ID,
    clearinghouseId,
    alphaWithdrawDest.publicKey(),
    alphaWithdrawMuxedId,
    deskAlphaId,
    buyerNewQuote,
    buyerNewBase,
    alphaNewSecret,
    POST_TRADE_NOTE_NONCE
  );
  const wSig = ml_dsa65.sign(wMsg, alphaPq.secretKey, { context: enc.encode(CTX_WITHDRAW) });
  const withdrawTx = await invokeSend(sessionKp, clearinghouseId, 'withdraw_margin', [
    alphaWithdrawM.scVal,
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(buyerNewQuote, { type: 'i128' }),
    nativeToScVal(buyerNewBase, { type: 'i128' }),
    nativeToScVal(alphaNewSecret, { type: 'u256' }),
    nativeToScVal(POST_TRADE_NOTE_NONCE, { type: 'u256' }),
    xdr.ScVal.scvVec(wProof.pathElements.map((x) => nativeToScVal(x, { type: 'u256' }))),
    xdr.ScVal.scvVec(wProof.pathIndices.map((x) => nativeToScVal(x, { type: 'u32' }))),
    xdr.ScVal.scvBytes(Buffer.from(wSig)),
  ]);
  console.log(
    `withdraw_margin (M... muxed id=${alphaWithdrawMuxedId}) PASS:`,
    withdrawTx.explorerUrl,
    withdrawTx.metrics
  );

  const attack4bErr = await simulateExpectReject(
    sessionKp,
    clearinghouseId,
    'withdraw_margin',
    [
      alphaWithdrawM.scVal,
      nativeToScVal(deskAlphaId, { type: 'u64' }),
      nativeToScVal(buyerNewQuote, { type: 'i128' }),
      nativeToScVal(buyerNewBase, { type: 'i128' }),
      nativeToScVal(alphaNewSecret, { type: 'u256' }),
      nativeToScVal(POST_TRADE_NOTE_NONCE, { type: 'u256' }),
      xdr.ScVal.scvVec(wProof.pathElements.map((x) => nativeToScVal(x, { type: 'u256' }))),
      xdr.ScVal.scvVec(wProof.pathIndices.map((x) => nativeToScVal(x, { type: 'u32' }))),
      xdr.ScVal.scvBytes(Buffer.from(wSig)),
    ],
    'Error(Contract, #24)'
  );
  console.log('Attack 4b (Double-Withdraw NullifierAlreadySpent #24) REJECTED:', attack4bErr);

  const deliveredTustb = await simulateRead(sessionKp, tustbId, 'balance', [
    Address.fromString(alphaWithdrawDest.publicKey()).toScVal(),
  ]);
  if (BigInt(deliveredTustb) !== buyerNewBase) {
    throw new Error(`Expected ${buyerNewBase} tUSTB delivered, got ${deliveredTustb}`);
  }

  console.log('\n=== STEP 8: Live On-Chain Ownership-Bound cancel_quote + Cross-Desk DoS + extend_ttl ===');
  const cancelTestBodySalt = randomFieldElement();
  const cancelTestSecret = randomFieldElement();
  const cancelTestBody = ops.quoteBodyCommitment(
    0n,
    buyerLimitPrice,
    buyerSize,
    cancelTestBodySalt,
    cancelTestSecret,
    epochId
  );
  const cancelTestCommitMsg = buildCommitQuoteMessage(
    NETWORK_ID,
    clearinghouseId,
    epochId,
    deskAlphaId,
    cancelTestBody
  );
  const cancelTestCommitSig = ml_dsa65.sign(cancelTestCommitMsg, alphaPq.secretKey, {
    context: enc.encode(CTX_QUOTE),
  });
  const cancelQuoteCommitTx = await invokeSend(sessionKp, clearinghouseId, 'commit_quote', [
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(cancelTestBody, { type: 'u256' }),
    xdr.ScVal.scvBytes(Buffer.from(cancelTestCommitSig)),
  ]);
  console.log('Committed throwaway quote #2 for live cancel test:', cancelQuoteCommitTx.explorerUrl);

  // Cross-desk cancel DoS attack: Desk Beta tries to cancel Desk Alpha's quote #2 -> Error(Contract, #36)
  const crossCancelMsg = buildCancelQuoteMessage(
    NETWORK_ID,
    clearinghouseId,
    epochId,
    deskBetaId,
    cancelTestBody,
    cancelTestSecret
  );
  const crossCancelSig = ml_dsa65.sign(crossCancelMsg, betaPq.secretKey, {
    context: enc.encode(CTX_CANCEL),
  });
  const attack5Err = await simulateExpectReject(
    betaKp,
    clearinghouseId,
    'cancel_quote',
    [
      nativeToScVal(epochId, { type: 'u64' }),
      nativeToScVal(deskBetaId, { type: 'u64' }),
      nativeToScVal(cancelTestBody, { type: 'u256' }),
      nativeToScVal(cancelTestSecret, { type: 'u256' }),
      xdr.ScVal.scvBytes(Buffer.from(crossCancelSig)),
    ],
    'Error(Contract, #36)'
  );
  console.log('Attack 5 (Cross-Desk Cancel DoS QuoteNotFound #36) REJECTED:', attack5Err);

  // Legitimate owner cancel by Desk Alpha -> SUCCESS!
  const ownerCancelMsg = buildCancelQuoteMessage(
    NETWORK_ID,
    clearinghouseId,
    epochId,
    deskAlphaId,
    cancelTestBody,
    cancelTestSecret
  );
  const ownerCancelSig = ml_dsa65.sign(ownerCancelMsg, alphaPq.secretKey, {
    context: enc.encode(CTX_CANCEL),
  });
  const cancelAlphaTx = await invokeSend(sessionKp, clearinghouseId, 'cancel_quote', [
    nativeToScVal(epochId, { type: 'u64' }),
    nativeToScVal(deskAlphaId, { type: 'u64' }),
    nativeToScVal(cancelTestBody, { type: 'u256' }),
    nativeToScVal(cancelTestSecret, { type: 'u256' }),
    xdr.ScVal.scvBytes(Buffer.from(ownerCancelSig)),
  ]);
  const expectedCancelNull = ops.quoteNullifier(
    ops.boundQuoteCommitment(deskAlphaId, epochId, cancelTestBody),
    cancelTestSecret
  );
  if (BigInt(cancelAlphaTx.retval) !== expectedCancelNull) {
    throw new Error(`cancel_quote nullifier mismatch! got=${cancelAlphaTx.retval}, expected=${expectedCancelNull}`);
  }
  console.log('cancel_quote (legitimate owner Alpha) PASS:', cancelAlphaTx.explorerUrl, cancelAlphaTx.metrics);

  // Permissionless extend_ttl() smoke checks on BOTH clearinghouse and tUSTB!
  const [extChTx, extTokenTx] = await Promise.all([
    invokeSend(sessionKp, clearinghouseId, 'extend_ttl', []),
    invokeSend(betaKp, tustbId, 'extend_ttl', []),
  ]);
  console.log('extend_ttl clearinghouse PASS:', extChTx.explorerUrl);
  console.log('extend_ttl tUSTB PASS        :', extTokenTx.explorerUrl);

  const telemetry = {
    mlDsaSignMs,
    proveMs,
    depositCpuInstructions: depAlphaTx.metrics.instructions,
    commitQuoteCpuInstructions: commitAlphaTx.metrics.instructions,
    settleCpuInstructions: settleTx.metrics.instructions,
    withdrawCpuInstructions: withdrawTx.metrics.instructions,
    cancelQuoteCpuInstructions: cancelAlphaTx.metrics.instructions,
  };

  const attackProofs = {
    attack1_tamperedBalance: attack1Err,
    attack2_oracleCollar: attack2Err,
    attack3_forgedMlDsa65: attack3Err,
    attack4_settlementReplay: attack4Err,
    attack4b_doubleWithdraw: attack4bErr,
    attack5_crossDeskCancel: attack5Err,
  };

  const referenceQuoteAttackSample = {
    epochId: epochId.toString(),
    deskId: deskAlphaId.toString(),
    quoteBodyComm: buyerQuoteBody.toString(),
    mlDsaSignatureHex: Buffer.from(bQuoteSig).toString('hex'),
  };

  const deployment = {
    version: 3,
    network: 'testnet',
    networkPassphrase: Networks.TESTNET,
    rpcUrl: RPC_URL,
    friendbotUrl: FRIENDBOT_URL,
    tustbTokenId: tustbId,
    tustbWasmHash,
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
    auxiliaryTransactions: {
      cancelQuoteCommitAlpha: cancelQuoteCommitTx.hash,
      cancelQuoteAlpha: cancelAlphaTx.hash,
      extendTtlClearinghouse: extChTx.hash,
      extendTtlTustb: extTokenTx.hash,
    },
    referenceQuoteAttackSample,
    telemetry,
    attackProofs,
  };

  const receipt = {
    schema: 'veil30-settlement-receipt-v3',
    generatedAt: new Date().toISOString(),
    network: 'testnet',
    rpcUrl: RPC_URL,
    clearinghouseId,
    clearinghouseWasmHash,
    tustbTokenId: tustbId,
    tustbWasmHash,
    xlmSacId: XLM_SAC_ID,
    redstoneOracleId: REDSTONE_ORACLE_ID,
    epochId: epochId.toString(),
    aspRoot: aspRoot.toString(),
    quoteRoot: quoteRoot.toString(),
    postSettleBalRoot: postSettleBalRoot.toString(),
    buyerMemoHex: buyerMemoBuf.toString('hex'),
    sellerMemoHex: sellerMemoBuf.toString('hex'),
    referenceQuoteAttackSample,
    deskAlpha: {
      deskId: deskAlphaId.toString(),
      muxedDepositAddress: alphaW.wStr,
      mlDsa65PublicKeyBytes: alphaPq.publicKey.length,
      pkHash: alphaPkHash.toString(),
      withdrawDestination: alphaWithdrawM.mStr,
      withdrawBaseAddress: alphaWithdrawDest.publicKey(),
      withdrawMuxedId: alphaWithdrawMuxedId.toString(),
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
    auxiliaryTransactions: deployment.auxiliaryTransactions,
    telemetry,
    attackProofs,
  };

  const webConfigDir = path.join(ROOT_DIR, 'web', 'src', 'config');
  fs.mkdirSync(webConfigDir, { recursive: true });
  fs.writeFileSync(
    path.join(webConfigDir, 'testnet-deployment.json'),
    JSON.stringify(deployment, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(webConfigDir, 'reference-receipt.json'),
    JSON.stringify(receipt, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(ROOT_DIR, 'scripts', 'reference-receipt.json'),
    JSON.stringify(receipt, null, 2),
    'utf8'
  );
  console.log('\n=== V3 HARDENED PRODUCTION DEPLOYMENT & TESTNET E2E VERIFICATION 100% GREEN! ===');
  process.exit(0);
}

main().catch((err) => {
  console.error('\nV3 TESTNET DEPLOYMENT FAILED:', err);
  process.exit(1);
});
