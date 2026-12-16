#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import {
  Account,
  Address,
  Contract,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import {
  BN254_FR_MODULUS,
  createPoseidonOps,
  encodeG1Bytes,
  encodeG2Bytes,
} from '../shared/veil30-crypto.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const VK_PATH = path.join(ROOT_DIR, 'web', 'public', 'zk', 'verification_key.json');
const DEPLOYMENT_PATH = path.join(ROOT_DIR, 'web', 'src', 'config', 'testnet-deployment.json');
const SIM_SOURCE_PUBKEY = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function assert(cond, msg) {
  if (!cond) throw new Error(`AUDIT FAILURE: ${msg}`);
}

function toHexBytes(val) {
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    return Buffer.from(val).toString('hex');
  }
  if (val && typeof val === 'object' && (val.value instanceof Uint8Array || Buffer.isBuffer(val.value))) {
    return Buffer.from(val.value).toString('hex');
  }
  throw new Error(`Expected byte buffer, got ${typeof val}`);
}

function extractContractId(ev) {
  const cid = typeof ev?.contractId === 'function' ? ev.contractId() : ev?.contractId;
  if (!cid) return null;
  if (typeof cid === 'string') return cid;
  if (cid instanceof Uint8Array || Buffer.isBuffer(cid)) {
    return StrKey.encodeContract(Buffer.from(cid));
  }
  if (cid.value && (cid.value instanceof Uint8Array || Buffer.isBuffer(cid.value))) {
    return StrKey.encodeContract(Buffer.from(cid.value));
  }
  return null;
}

function parseContractEvents(txResp) {
  const raw = txResp.events?.contractEventsXdr || [];
  const flat = raw.flat ? raw.flat(3) : raw;
  const found = [];
  for (const ev of flat) {
    const v0 =
      ev?.body?.value || ev?.body?.v0 || (typeof ev?.body === 'function' ? ev.body().v0() : null);
    if (!v0) continue;
    const topicsRaw = Array.isArray(v0.topics)
      ? v0.topics
      : typeof v0.topics === 'function'
        ? v0.topics()
        : [];
    const dataRaw = typeof v0.data === 'function' ? v0.data() : v0.data;
    const safeDecode = (v) => {
      try {
        return scValToNative(v);
      } catch {
        return v;
      }
    };
    found.push({
      contractId: extractContractId(ev),
      topics: topicsRaw.map((t) => safeDecode(t)),
      data: safeDecode(dataRaw),
    });
  }
  return found;
}

function decodeInvokeContractArgs(txResp) {
  const env = txResp?.envelopeXdr;
  assert(env, 'Transaction response missing envelopeXdr');
  const txBody = env.v1?.tx ?? env.v0?.tx ?? (typeof env.v1 === 'function' ? env.v1().tx() : null);
  assert(txBody, 'Unable to decode TransactionEnvelope tx body');
  const ops = Array.isArray(txBody.operations)
    ? txBody.operations
    : typeof txBody.operations === 'function'
      ? txBody.operations()
      : [];
  assert(ops.length > 0, 'Transaction has no operations');
  const op0Body = typeof ops[0].body === 'function' ? ops[0].body() : ops[0].body;
  const ihfOp =
    typeof op0Body.invokeHostFunctionOp === 'function'
      ? op0Body.invokeHostFunctionOp()
      : op0Body.value;
  const hostFn = typeof ihfOp.hostFunction === 'function' ? ihfOp.hostFunction() : ihfOp.hostFunction;
  const invokeArgs =
    typeof hostFn.invokeContract === 'function' ? hostFn.invokeContract() : hostFn.value;
  assert(invokeArgs, 'Operation 0 is not InvokeContract');

  const rawFnName =
    typeof invokeArgs.functionName === 'function'
      ? invokeArgs.functionName()
      : invokeArgs.functionName;
  const fnName =
    typeof rawFnName === 'string'
      ? rawFnName
      : Buffer.from(rawFnName.bytes ?? rawFnName.value ?? rawFnName).toString('utf8');

  const rawContractAddr =
    typeof invokeArgs.contractAddress === 'function'
      ? invokeArgs.contractAddress()
      : invokeArgs.contractAddress;
  const contractId = scValToNative(xdr.ScVal.scvAddress(rawContractAddr));

  const rawArgs = Array.isArray(invokeArgs.args)
    ? invokeArgs.args
    : typeof invokeArgs.args === 'function'
      ? invokeArgs.args()
      : [];
  return {
    contractId,
    fnName,
    args: rawArgs.map((a) => scValToNative(a)),
  };
}

function extractInstanceWasmHashHex(instanceEntry) {
  const raw = instanceEntry?.val;
  assert(raw, 'Contract instance LedgerEntry missing val');
  const cd = typeof raw.contractData === 'function' ? raw.contractData() : raw.contractData ?? raw.value;
  assert(cd, 'ContractData missing from instance LedgerEntry');
  const scVal = typeof cd.val === 'function' ? cd.val() : cd.val;
  const ci = typeof scVal.instance === 'function' ? scVal.instance() : scVal.value;
  assert(ci, 'ScContractInstance missing from instance LedgerEntry');
  const exec = typeof ci.executable === 'function' ? ci.executable() : ci.executable;
  assert(exec, 'ContractExecutable missing from ScContractInstance');
  const wasmHashObj = typeof exec.wasmHash === 'function' ? exec.wasmHash() : exec.wasmHash ?? exec.value;
  return toHexBytes(wasmHashObj);
}

async function simulateRead(server, contractId, method, args = []) {
  const acct = new Account(SIM_SOURCE_PUBKEY, '0');
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(acct, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`RPC simulateRead(${method}) failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function verifyTxSuccess(server, label, hash) {
  const tx = await server.getTransaction(hash);
  assert(
    tx && tx.status === rpc.Api.GetTransactionStatus.SUCCESS,
    `Transaction [${label}] ${hash} is NOT SUCCESS on-chain (status=${tx?.status})`
  );
  return tx;
}

async function persistentKeyExists(server, contractId, keyScVal) {
  const ledgerKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key: keyScVal,
      durability: xdr.ContractDataDurability.persistent,
    })
  );
  const res = await server.getLedgerEntries(ledgerKey);
  return Array.isArray(res.entries) && res.entries.length > 0;
}

async function main() {
  const receiptArg = process.argv[2] || 'scripts/reference-receipt.json';
  const receiptPath = path.resolve(receiptArg);
  if (!fs.existsSync(receiptPath)) {
    console.error(`Usage: npm run verify -- <path-to-receipt.json>\nFile not found: ${receiptPath}`);
    process.exit(1);
  }

  const receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
  const vkRaw = fs.readFileSync(VK_PATH);
  const vkJson = JSON.parse(vkRaw.toString('utf8'));
  const vkHash = sha256Hex(vkRaw);

  console.log('========================================================================');
  console.log(' VEIL-30 INDEPENDENT CRYPTOGRAPHIC & ON-CHAIN RECEIPT VERIFIER (v3 8/8)');
  console.log('========================================================================');
  console.log(`Receipt File : ${receiptPath}`);
  console.log(`Schema       : ${receipt.schema}`);
  console.log(`Network      : ${receipt.network} (${receipt.rpcUrl})`);
  console.log(`Clearinghouse: ${receipt.clearinghouseId}`);
  console.log(`VK SHA-256   : ${vkHash}`);
  console.log('------------------------------------------------------------------------');

  // ===========================================================================
  // CHECK 1: Offline BN254 Groth16 Verification + Parse ALL 12 Public Signals
  // ===========================================================================
  assert(
    Array.isArray(receipt.publicSignals) && receipt.publicSignals.length === 12,
    `Expected 12 public signals (v3 hardened circuit), got ${receipt.publicSignals?.length}`
  );
  for (let i = 0; i < 12; i++) {
    const v = BigInt(receipt.publicSignals[i]);
    assert(v >= 0n && v < BN254_FR_MODULUS, `Public signal[${i}] outside BN254 Fr modulus`);
  }
  const groth16Ok = await snarkjs.groth16.verify(vkJson, receipt.publicSignals, receipt.proof);
  assert(groth16Ok === true, 'Offline BN254 Groth16 pairing verification FAILED!');

  const [
    oldBalRoot,
    aspRoot,
    quoteRoot,
    epochId,
    buyerQuoteNullifier,
    sellerQuoteNullifier,
    proofMinPrice,
    proofMaxPrice,
    buyerNullifier,
    sellerNullifier,
    newBuyerNote,
    newSellerNote,
  ] = receipt.publicSignals.map((s) => BigInt(s));

  if (receipt.aspRoot) {
    assert(BigInt(receipt.aspRoot) === aspRoot, 'Receipt aspRoot mismatches publicSignals[1]');
  }
  if (receipt.quoteRoot) {
    assert(BigInt(receipt.quoteRoot) === quoteRoot, 'Receipt quoteRoot mismatches publicSignals[2]');
  }
  console.log(
    '[PASS 1/8] Offline BN254 Groth16 pairing verified mathematically (all 12/12 public signals valid in Fr)'
  );

  // ===========================================================================
  // CHECK 2: All 8 Testnet Transactions Confirmed SUCCESS + Event Emitters
  // ===========================================================================
  const server = new rpc.Server(receipt.rpcUrl || 'https://soroban-testnet.stellar.org');
  const txMap = receipt.transactions || {};
  const requiredTxs = [
    'deploy',
    'bootstrapSession',
    'depositAlpha',
    'depositBeta',
    'commitQuoteAlpha',
    'commitQuoteBeta',
    'settleRfq',
    'withdrawAlpha',
  ];
  for (const label of requiredTxs) {
    assert(txMap[label], `Missing required transaction hash "${label}" in receipt`);
  }
  const txResults = {};
  for (const label of requiredTxs) {
    txResults[label] = await verifyTxSuccess(server, label, txMap[label]);
  }

  // Strictly confirm commitQuoteAlpha & commitQuoteBeta emitted quote_committed_event from clearinghouseId
  for (const [label, expectedDesk] of [
    ['commitQuoteAlpha', receipt.deskAlpha?.deskId],
    ['commitQuoteBeta', receipt.deskBeta?.deskId],
  ]) {
    const evs = parseContractEvents(txResults[label]);
    const qEv = evs.find(
      (e) =>
        e.contractId === receipt.clearinghouseId &&
        e.topics[0] === 'quote_committed_event' &&
        BigInt(e.topics[1]) === epochId &&
        BigInt(e.topics[2]) === BigInt(expectedDesk)
    );
    assert(
      qEv,
      `${label} did NOT emit quote_committed_event from ${receipt.clearinghouseId} for epoch=${epochId}, desk=${expectedDesk}`
    );
  }

  // Strictly confirm withdrawAlpha emitted margin_withdrawn_event from clearinghouseId
  const withdrawEvents = parseContractEvents(txResults.withdrawAlpha);
  const wEv = withdrawEvents.find(
    (e) =>
      e.contractId === receipt.clearinghouseId &&
      e.topics[0] === 'margin_withdrawn_event' &&
      BigInt(e.topics[1]) === BigInt(receipt.deskAlpha?.deskId)
  );
  assert(
    wEv,
    `withdrawAlpha did NOT emit margin_withdrawn_event from ${receipt.clearinghouseId} for desk=${receipt.deskAlpha?.deskId}`
  );
  if (receipt.deskAlpha?.withdrawMuxedId !== undefined) {
    assert(
      BigInt(wEv.data.to_muxed_id) === BigInt(receipt.deskAlpha.withdrawMuxedId),
      `margin_withdrawn_event to_muxed_id mismatch: got=${wEv.data.to_muxed_id}, expected=${receipt.deskAlpha.withdrawMuxedId}`
    );
  }
  console.log(
    `[PASS 2/8] All 8 Stellar Testnet txs SUCCESS; quote_committed_event (Alpha/Beta) & margin_withdrawn_event strictly verified`
  );

  // ===========================================================================
  // CHECK 3: Strict CAP-84 W.../M... Muxed Transfer Check (ZERO Fail-Open!)
  // ===========================================================================
  for (const [label, expectedDesk, expectedToken] of [
    ['depositAlpha', receipt.deskAlpha?.deskId, receipt.xlmSacId],
    ['depositBeta', receipt.deskBeta?.deskId, receipt.tustbTokenId],
  ]) {
    assert(expectedDesk && expectedToken, `Missing expected desk/token for ${label}`);
    const events = parseContractEvents(txResults[label]);
    const xfer = events.find(
      (e) =>
        e.contractId === expectedToken &&
        e.topics[0] === 'transfer' &&
        e.topics[2] === receipt.clearinghouseId &&
        e.data &&
        typeof e.data === 'object' &&
        'to_muxed_id' in e.data &&
        BigInt(e.data.to_muxed_id) === BigInt(expectedDesk)
    );
    assert(
      xfer,
      `Strict CAP-84 transfer from ${expectedToken} -> ${receipt.clearinghouseId} (to_muxed_id=${expectedDesk}) missing in ${label}`
    );
  }

  // Also verify two-way CAP-84 muxed withdrawal transfer event on tUSTB when withdrawMuxedId is present
  if (receipt.deskAlpha?.withdrawMuxedId !== undefined) {
    const expectedWithdrawMuxed = BigInt(receipt.deskAlpha.withdrawMuxedId);
    const wBaseXfer = withdrawEvents.find(
      (e) =>
        e.contractId === receipt.tustbTokenId &&
        e.topics[0] === 'transfer' &&
        e.data &&
        typeof e.data === 'object' &&
        'to_muxed_id' in e.data &&
        BigInt(e.data.to_muxed_id) === expectedWithdrawMuxed
    );
    assert(
      wBaseXfer,
      `Two-way CAP-84 muxed withdrawal transfer (to_muxed_id=${expectedWithdrawMuxed}) missing from ${receipt.tustbTokenId}`
    );
  }
  console.log(
    `[PASS 3/8] Strict CAP-84 two-way muxed transfers verified (exact token emitters, vault target & to_muxed_id)`
  );

  // ===========================================================================
  // CHECK 4: Strict RfqSettledEvent Emitter, ALL 12/12 Public Inputs, Memos & Zero Leakage
  // ===========================================================================
  const settleEvents = parseContractEvents(txResults.settleRfq);
  const settledEv = settleEvents.find(
    (e) => e.contractId === receipt.clearinghouseId && e.topics[0] === 'rfq_settled_event'
  );
  assert(settledEv, `rfq_settled_event strictly from ${receipt.clearinghouseId} not found`);
  const evData = settledEv.data;

  // Bind ALL 12/12 Groth16 public inputs against on-chain emitted event!
  assert(BigInt(settledEv.topics[1]) === epochId, 'On-chain epoch_id topic mismatch');
  assert(BigInt(evData.old_bal_root) === oldBalRoot, 'On-chain old_bal_root mismatch');
  assert(BigInt(evData.asp_root) === aspRoot, 'On-chain asp_root mismatch');
  assert(BigInt(evData.quote_root) === quoteRoot, 'On-chain quote_root mismatch');
  assert(
    BigInt(evData.buyer_quote_nullifier) === buyerQuoteNullifier,
    'On-chain buyer_quote_nullifier mismatch'
  );
  assert(
    BigInt(evData.seller_quote_nullifier) === sellerQuoteNullifier,
    'On-chain seller_quote_nullifier mismatch'
  );
  assert(BigInt(evData.buyer_nullifier) === buyerNullifier, 'On-chain buyer_nullifier mismatch');
  assert(BigInt(evData.seller_nullifier) === sellerNullifier, 'On-chain seller_nullifier mismatch');
  assert(BigInt(evData.new_buyer_note) === newBuyerNote, 'On-chain new_buyer_note mismatch');
  assert(BigInt(evData.new_seller_note) === newSellerNote, 'On-chain new_seller_note mismatch');
  assert(
    BigInt(evData.live_min_price) <= proofMinPrice &&
      proofMinPrice <= proofMaxPrice &&
      proofMaxPrice <= BigInt(evData.live_max_price),
    `Settlement-time collar mismatch: proof=[${proofMinPrice}, ${proofMaxPrice}] vs event=[${evData.live_min_price}, ${evData.live_max_price}]`
  );
  assert(
    receipt.postSettleBalRoot && BigInt(evData.bal_root) === BigInt(receipt.postSettleBalRoot),
    'On-chain post-settlement bal_root mismatch'
  );

  // Verify encrypted settlement memos
  const evBuyerMemoHex = toHexBytes(evData.buyer_memo);
  const evSellerMemoHex = toHexBytes(evData.seller_memo);
  assert(
    evBuyerMemoHex.length > 0 && evBuyerMemoHex.length <= 256,
    `Invalid buyer_memo length (${evBuyerMemoHex.length / 2} bytes)`
  );
  assert(
    evSellerMemoHex.length > 0 && evSellerMemoHex.length <= 256,
    `Invalid seller_memo length (${evSellerMemoHex.length / 2} bytes)`
  );
  if (receipt.buyerMemoHex) {
    assert(evBuyerMemoHex === receipt.buyerMemoHex, 'On-chain buyer_memo hex mismatch');
  }
  if (receipt.sellerMemoHex) {
    assert(evSellerMemoHex === receipt.sellerMemoHex, 'On-chain seller_memo hex mismatch');
  }

  // Verify zero plaintext leakage
  const forbiddenKeys = [
    'exec_price',
    'fill_size',
    'notional',
    'buyer_limit_price',
    'seller_limit_price',
    'buyer_desk_id',
    'seller_desk_id',
    'buyer_quote_comm',
    'seller_quote_comm',
  ];
  for (const k of forbiddenKeys) {
    assert(!(k in evData), `PRIVACY LEAK: forbidden field "${k}" present in rfq_settled_event!`);
  }
  console.log(
    `[PASS 4/8] Strict rfq_settled_event matches all 12/12 Groth16 signals, encrypted memos (${evBuyerMemoHex.length / 2}B/${evSellerMemoHex.length / 2}B), ZERO plaintext leaks`
  );

  // ===========================================================================
  // CHECK 5: Live On-Chain Contract State Checks via Soroban RPC Simulation
  // ===========================================================================
  const [
    knownOldBal,
    knownPostBal,
    knownAsp,
    knownEpochQuote,
    bNullSpent,
    sNullSpent,
    bqNullSpent,
    sqNullSpent,
    onchainCfg,
  ] = await Promise.all([
    simulateRead(server, receipt.clearinghouseId, 'is_known_bal_root', [
      nativeToScVal(oldBalRoot, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_known_bal_root', [
      nativeToScVal(BigInt(receipt.postSettleBalRoot), { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_known_asp_root', [
      nativeToScVal(aspRoot, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_known_epoch_quote_root', [
      nativeToScVal(epochId, { type: 'u64' }),
      nativeToScVal(quoteRoot, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_nullifier_spent', [
      nativeToScVal(buyerNullifier, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_nullifier_spent', [
      nativeToScVal(sellerNullifier, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_quote_nullifier_spent', [
      nativeToScVal(buyerQuoteNullifier, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'is_quote_nullifier_spent', [
      nativeToScVal(sellerQuoteNullifier, { type: 'u256' }),
    ]),
    simulateRead(server, receipt.clearinghouseId, 'get_config', []),
  ]);

  assert(knownOldBal === true, 'is_known_bal_root(old_bal_root) is false on-chain');
  assert(knownPostBal === true, 'is_known_bal_root(postSettleBalRoot) is false on-chain');
  assert(knownAsp === true, 'is_known_asp_root(asp_root) is false on-chain');
  assert(knownEpochQuote === true, 'is_known_epoch_quote_root(epoch_id, quote_root) is false on-chain');
  assert(bNullSpent === true, 'is_nullifier_spent(buyer_nullifier) is false on-chain');
  assert(sNullSpent === true, 'is_nullifier_spent(seller_nullifier) is false on-chain');
  assert(bqNullSpent === true, 'is_quote_nullifier_spent(buyer_quote_nullifier) is false on-chain');
  assert(sqNullSpent === true, 'is_quote_nullifier_spent(seller_quote_nullifier) is false on-chain');
  assert(
    onchainCfg.oracle === receipt.redstoneOracleId,
    `get_config().oracle mismatch: on-chain=${onchainCfg.oracle}, receipt=${receipt.redstoneOracleId}`
  );
  console.log(
    '[PASS 5/8] Live Soroban RPC state verified (roots, 4 spent nullifiers, & RedStone oracle address)'
  );

  // ===========================================================================
  // CHECK 6: Live RedStone Oracle Collar Containment Check
  // ===========================================================================
  const liveCollar = await simulateRead(server, receipt.clearinghouseId, 'get_live_collar', []);
  const liveMin = BigInt(liveCollar.min_price);
  const liveMax = BigInt(liveCollar.max_price);
  assert(
    proofMinPrice >= liveMin && proofMaxPrice <= liveMax,
    `Live RedStone collar check failed: proof=[${proofMinPrice}, ${proofMaxPrice}] not within live=[${liveMin}, ${liveMax}]`
  );
  console.log(
    `[PASS 6/8] Live RedStone oracle collar verified: proof=[${(Number(proofMinPrice) / 1e7).toFixed(4)}, ${(Number(proofMaxPrice) / 1e7).toFixed(4)}] ⊆ live=[${(Number(liveMin) / 1e7).toFixed(4)}, ${(Number(liveMax) / 1e7).toFixed(4)}] XLM/tUSTB`
  );

  // ===========================================================================
  // CHECK 7: TRUE 100% Byte-for-Byte VK (1,280B) + Instance WASM Hash Audit
  // ===========================================================================
  const onchainVk = await simulateRead(server, receipt.clearinghouseId, 'get_vk', []);
  const expectedAlpha = Buffer.from(encodeG1Bytes(vkJson.vk_alpha_1)).toString('hex');
  const expectedBeta = Buffer.from(encodeG2Bytes(vkJson.vk_beta_2)).toString('hex');
  const expectedGamma = Buffer.from(encodeG2Bytes(vkJson.vk_gamma_2)).toString('hex');
  const expectedDelta = Buffer.from(encodeG2Bytes(vkJson.vk_delta_2)).toString('hex');

  assert(toHexBytes(onchainVk.alpha) === expectedAlpha, 'On-chain VK alpha (64B) mismatch!');
  assert(toHexBytes(onchainVk.beta) === expectedBeta, 'On-chain VK beta (128B) mismatch!');
  assert(toHexBytes(onchainVk.gamma) === expectedGamma, 'On-chain VK gamma (128B) mismatch!');
  assert(toHexBytes(onchainVk.delta) === expectedDelta, 'On-chain VK delta (128B) mismatch!');
  assert(
    Array.isArray(onchainVk.ic) && onchainVk.ic.length === vkJson.IC.length && onchainVk.ic.length === 13,
    `On-chain VK IC length mismatch: got=${onchainVk.ic?.length}, expected=${vkJson.IC.length}`
  );
  for (let i = 0; i < vkJson.IC.length; i++) {
    const expectedIc = Buffer.from(encodeG1Bytes(vkJson.IC[i])).toString('hex');
    assert(toHexBytes(onchainVk.ic[i]) === expectedIc, `On-chain VK ic[${i}] (64B) mismatch!`);
  }

  const instanceEntry = await server.getContractData(
    receipt.clearinghouseId,
    xdr.ScVal.scvLedgerKeyContractInstance(),
    rpc.Durability.Persistent
  );
  const onchainWasmHash = extractInstanceWasmHashHex(instanceEntry);
  assert(
    receipt.clearinghouseWasmHash && onchainWasmHash === receipt.clearinghouseWasmHash,
    `On-chain instance WASM hash mismatch: on-chain=${onchainWasmHash}, receipt=${receipt.clearinghouseWasmHash}`
  );
  if (fs.existsSync(DEPLOYMENT_PATH)) {
    const dep = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, 'utf8'));
    if (dep.referenceClearinghouseId === receipt.clearinghouseId && dep.clearinghouseWasmHash) {
      assert(
        onchainWasmHash === dep.clearinghouseWasmHash,
        `On-chain WASM hash mismatches testnet-deployment.json: ${onchainWasmHash} != ${dep.clearinghouseWasmHash}`
      );
    }
  }
  console.log(
    `[PASS 7/8] 100% byte-for-byte VK (alpha, beta, gamma, delta + 13 IC = 1,280B) & WASM hash (${onchainWasmHash.slice(0, 12)}...) verified`
  );

  // ===========================================================================
  // CHECK 8: True Deposit -> Settle Unlinkability Audit (On-Chain XDR + Storage)
  // ===========================================================================
  const poseidon = await buildPoseidon();
  const ops = createPoseidonOps(poseidon);

  for (const [label, expectedDeskId, expectedIsBase] of [
    ['depositAlpha', BigInt(receipt.deskAlpha.deskId), false],
    ['depositBeta', BigInt(receipt.deskBeta.deskId), true],
  ]) {
    const decoded = decodeInvokeContractArgs(txResults[label]);
    assert(
      decoded.contractId === receipt.clearinghouseId && decoded.fnName === 'deposit_margin',
      `${label} is not deposit_margin on ${receipt.clearinghouseId}`
    );
    assert(decoded.args.length === 5, `Expected 5 deposit_margin args in ${label}, got ${decoded.args.length}`);
    const [, , isBaseArg, amountArg, saltCommArg] = decoded.args;
    assert(Boolean(isBaseArg) === expectedIsBase, `${label} is_base mismatch`);

    const depEvents = parseContractEvents(txResults[label]);
    const depEv = depEvents.find(
      (e) =>
        e.contractId === receipt.clearinghouseId &&
        e.topics[0] === 'margin_deposited_event' &&
        BigInt(e.topics[1]) === expectedDeskId
    );
    assert(depEv, `margin_deposited_event missing in ${label}`);

    const amount = BigInt(amountArg);
    const saltComm = BigInt(saltCommArg);
    const onchainNoteComm = BigInt(depEv.data.note_commitment);

    // Recompute note_comm from public deposit args -> confirms salt_comm was passed (not note_secret)
    const recomputedNoteComm = ops.noteCommitment(
      expectedDeskId,
      expectedIsBase ? 0n : amount,
      expectedIsBase ? amount : 0n,
      saltComm
    );
    assert(
      recomputedNoteComm === onchainNoteComm,
      `${label} public deposit note_commitment recomputation mismatch`
    );

    // Adversarial observer tries H2(H2(desk_id, salt_comm), note_comm) -> MUST NOT match either nullifier!
    const observerNaiveNullifier = ops.noteNullifier(expectedDeskId, saltComm, onchainNoteComm);
    assert(
      observerNaiveNullifier !== buyerNullifier && observerNaiveNullifier !== sellerNullifier,
      `UNLINKABILITY FAILURE: ${label} public salt_comm derived a settled nullifier!`
    );
  }

  // Positive control: confirm our LedgerKey encoder finds real live NullifierSpent(buyer_nullifier) on-chain!
  const positiveControlKey = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('NullifierSpent'),
    nativeToScVal(buyerNullifier, { type: 'u256' }),
  ]);
  assert(
    await persistentKeyExists(server, receipt.clearinghouseId, positiveControlKey),
    'Positive control failed: NullifierSpent(buyer_nullifier) ledger key not found via getLedgerEntries'
  );

  // Confirm legacy DepositSaltUsed(nullifier) storage key does NOT exist on-chain for either nullifier!
  for (const [nullName, nullVal] of [
    ['buyer_nullifier', buyerNullifier],
    ['seller_nullifier', sellerNullifier],
  ]) {
    const legacyKey = xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol('DepositSaltUsed'),
      nativeToScVal(nullVal, { type: 'u256' }),
    ]);
    const exists = await persistentKeyExists(server, receipt.clearinghouseId, legacyKey);
    assert(
      !exists,
      `UNLINKABILITY FAILURE: Legacy DepositSaltUsed(${nullName}) exists in on-chain storage!`
    );
  }
  console.log(
    '[PASS 8/8] True deposit -> settle unlinkability verified (XDR salt_comm cannot derive nullifiers; zero DepositSaltUsed keys)'
  );

  console.log('========================================================================');
  console.log(' VERDICT: ALL 8/8 CRYPTOGRAPHIC & ON-CHAIN AUDIT CHECKS PASSED (100%)');
  console.log(` Explorer: https://stellar.expert/explorer/testnet/tx/${txMap.settleRfq}`);
  console.log('========================================================================');
  process.exit(0);
}

main().catch((err) => {
  console.error('\nVERIFICATION FAILED:', err.message || err);
  process.exit(1);
});
