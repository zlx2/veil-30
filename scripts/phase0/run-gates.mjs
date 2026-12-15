import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  Address,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const GATE_CONTRACT_ID = 'CBLFDJ4DGZEVWPEB5BYDFGZO5HJFE63KPRJXYCWWGNMTUHYQJ6BU4K5G';
const XLM_SAC_ID = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const REDSTONE_ORACLE_ID = 'CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3';

const server = new rpc.Server(RPC_URL);

function bigIntToBe32(val) {
  const n = BigInt(val);
  const hex = n.toString(16).padStart(64, '0');
  return Buffer.from(hex, 'hex');
}

function encodeG1(pt) {
  // snarkjs G1: [x, y, "1"] -> be32(x) || be32(y)
  return Buffer.concat([bigIntToBe32(pt[0]), bigIntToBe32(pt[1])]);
}

function encodeG2(pt) {
  // EIP-197 / Soroban BN254 G2: be32(x_c1) || be32(x_c0) || be32(y_c1) || be32(y_c0)
  // snarkjs G2: [[x_c0, x_c1], [y_c0, y_c1], ["1", "0"]]
  return Buffer.concat([
    bigIntToBe32(pt[0][1]),
    bigIntToBe32(pt[0][0]),
    bigIntToBe32(pt[1][1]),
    bigIntToBe32(pt[1][0]),
  ]);
}

function scMapSorted(entries) {
  const sorted = [...entries].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return xdr.ScVal.scvMap(
    sorted.map(([k, v]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: v }))
  );
}

function encodeVkScVal(vk) {
  return scMapSorted([
    ['alpha', xdr.ScVal.scvBytes(encodeG1(vk.vk_alpha_1))],
    ['beta', xdr.ScVal.scvBytes(encodeG2(vk.vk_beta_2))],
    ['gamma', xdr.ScVal.scvBytes(encodeG2(vk.vk_gamma_2))],
    ['delta', xdr.ScVal.scvBytes(encodeG2(vk.vk_delta_2))],
    ['ic', xdr.ScVal.scvVec(vk.IC.map((pt) => xdr.ScVal.scvBytes(encodeG1(pt))))],
  ]);
}

function encodeProofScVal(proof) {
  return scMapSorted([
    ['a', xdr.ScVal.scvBytes(encodeG1(proof.pi_a))],
    ['b', xdr.ScVal.scvBytes(encodeG2(proof.pi_b))],
    ['c', xdr.ScVal.scvBytes(encodeG1(proof.pi_c))],
  ]);
}

function encodeMuxedContractAddress(contractId, deskIdBigInt) {
  const rawCid = StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(BigInt(deskIdBigInt));
  const wStr = StrKey.encodeMuxedContract(Buffer.concat([rawCid, idBuf]));
  return { wStr, scVal: Address.fromString(wStr).toScVal() };
}

async function fundViaFriendbot(pubKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pubKey)}`);
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`Friendbot failed (${res.status}): ${txt}`);
  }
  return res.json();
}

function extractCpuAndMem(sim) {
  const td = sim.transactionData?.build?.();
  let instructions = null;
  let readBytes = null;
  let writeBytes = null;
  if (td) {
    const res = typeof td.resources === 'function' ? td.resources() : td.resources;
    if (res) {
      const getVal = (k) => (typeof res[k] === 'function' ? res[k]() : res[k]);
      instructions = Number(getVal('instructions') ?? 0);
      readBytes = Number(getVal('diskReadBytes') ?? getVal('readBytes') ?? 0);
      writeBytes = Number(getVal('writeBytes') ?? 0);
    }
  }
  return {
    instructions,
    readBytes,
    writeBytes,
    minResourceFee: sim.minResourceFee,
  };
}

async function invokeAndSend(keypair, contractId, method, args) {
  const account = await server.getAccount(keypair.publicKey());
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
    throw new Error(`Simulation failed for ${method}: ${sim.error}`);
  }
  const metrics = extractCpuAndMem(sim);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(keypair);

  const sendResp = await server.sendTransaction(prepared);
  if (sendResp.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR for ${method}: ${JSON.stringify(sendResp.errorResult?.toXDR('base64') || sendResp)}`);
  }

  // Poll until confirmed
  let txResp;
  for (let i = 0; i < 40; i++) {
    txResp = await server.getTransaction(sendResp.hash);
    if (txResp.status !== rpc.Api.GetTransactionStatus.NOT_FOUND) {
      break;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }

  if (!txResp || txResp.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Tx ${sendResp.hash} did not succeed: ${txResp?.status}`);
  }

  const retval = txResp.returnValue ? scValToNative(txResp.returnValue) : null;
  return {
    hash: sendResp.hash,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendResp.hash}`,
    ledger: txResp.ledger,
    retval,
    metrics,
    events: txResp.events || null,
    resultMetaXdr: txResp.resultMetaXdr,
  };
}

async function simulateExpectFail(keypair, contractId, method, args) {
  const account = await server.getAccount(keypair.publicKey());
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
    throw new Error(`Expected simulation failure for ${method}, but it SUCCEEDED!`);
  }
  return sim.error;
}

async function main() {
  const report = {
    timestamp: new Date().toISOString(),
    network: 'Stellar Testnet (Protocol 30)',
    contractId: GATE_CONTRACT_ID,
    gates: {},
  };

  console.log('=== Funding ephemeral Testnet runner via Friendbot ===');
  const runner = Keypair.random();
  await fundViaFriendbot(runner.publicKey());
  console.log(`Funded runner: ${runner.publicKey()}`);

  // -------------------------------------------------------------------------
  // GATE 1: Ping deployed Protocol 30 contract
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 1: Protocol 30 Contract Liveness ===');
  const gate1 = await invokeAndSend(runner, GATE_CONTRACT_ID, 'ping', []);
  console.log('Gate 1 PASS:', gate1.retval, gate1.explorerUrl, gate1.metrics);
  report.gates.gate1 = {
    status: 'PASS',
    txHash: gate1.hash,
    explorerUrl: gate1.explorerUrl,
    ledger: gate1.ledger,
    retval: gate1.retval.map((x) => (typeof x === 'bigint' ? x.toString() : x)),
    metrics: gate1.metrics,
  };

  // -------------------------------------------------------------------------
  // GATE 2: BN254 Groth16 Proof Verification + Tamper Rejection
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 2: BN254 Groth16 Cross-Language Verification ===');
  const buildDir = path.resolve('circuits/build/probe_mul');
  const wasmPath = path.join(buildDir, 'probe_mul_js/probe_mul.wasm');
  const zkeyPath = path.join(buildDir, 'probe_mul_final.zkey');
  const vkJson = JSON.parse(fs.readFileSync(path.join(buildDir, 'verification_key.json'), 'utf8'));

  const t0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    { a: '17', b: '23' },
    wasmPath,
    zkeyPath
  );
  const proveMs = Math.round(performance.now() - t0);
  const offchainOk = await snarkjs.groth16.verify(vkJson, publicSignals, proof);
  if (!offchainOk) throw new Error('Off-chain snarkjs verify failed!');
  console.log(`Off-chain Groth16 proved in ${proveMs}ms, publicSignals=${JSON.stringify(publicSignals)}`);

  const vkScVal = encodeVkScVal(vkJson);
  const proofScVal = encodeProofScVal(proof);
  const pubInputsScVal = xdr.ScVal.scvVec(
    publicSignals.map((s) => nativeToScVal(BigInt(s), { type: 'u256' }))
  );

  const gate2 = await invokeAndSend(runner, GATE_CONTRACT_ID, 'verify_groth16', [
    vkScVal,
    proofScVal,
    pubInputsScVal,
  ]);
  if (gate2.retval !== true) throw new Error(`Gate 2 unexpected return: ${gate2.retval}`);
  console.log('Gate 2 VALID PROOF PASS:', gate2.explorerUrl, gate2.metrics);

  // Tamper test: change public signal 391 -> 392
  const tamperedPubScVal = xdr.ScVal.scvVec([nativeToScVal(392n, { type: 'u256' })]);
  const gate2TamperPubErr = await simulateExpectFail(runner, GATE_CONTRACT_ID, 'verify_groth16', [
    vkScVal,
    proofScVal,
    tamperedPubScVal,
  ]);
  console.log('Gate 2 TAMPER (public signal 391->392) REJECTED:', gate2TamperPubErr);

  // Tamper test: flip 1 bit in proof.c
  const tamperedProofC = encodeG1(proof.pi_c);
  tamperedProofC[63] ^= 0x01;
  const tamperedProofScVal = scMapSorted([
    ['a', xdr.ScVal.scvBytes(encodeG1(proof.pi_a))],
    ['b', xdr.ScVal.scvBytes(encodeG2(proof.pi_b))],
    ['c', xdr.ScVal.scvBytes(tamperedProofC)],
  ]);
  const gate2TamperBitErr = await simulateExpectFail(runner, GATE_CONTRACT_ID, 'verify_groth16', [
    vkScVal,
    tamperedProofScVal,
    pubInputsScVal,
  ]);
  console.log('Gate 2 TAMPER (1-bit flip in proof.c) REJECTED:', gate2TamperBitErr);

  report.gates.gate2 = {
    status: 'PASS',
    proveMs,
    publicSignals,
    txHash: gate2.hash,
    explorerUrl: gate2.explorerUrl,
    ledger: gate2.ledger,
    metrics: gate2.metrics,
    tamperPublicSignalError: gate2TamperPubErr,
    tamper1BitProofError: gate2TamperBitErr,
  };

  // -------------------------------------------------------------------------
  // GATE 3a: CAP-75 Poseidon(2) Cross-Language Exact Match
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 3a: CAP-75 Poseidon(2) circomlibjs <-> Soroban ===');
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const pLeft = 1234567890123456789012345n;
  const pRight = 9876543210987654321098765n;
  const expectedPoseidon = BigInt(F.toObject(poseidon([pLeft, pRight])));

  const gate3a = await invokeAndSend(runner, GATE_CONTRACT_ID, 'poseidon_hash2', [
    nativeToScVal(pLeft, { type: 'u256' }),
    nativeToScVal(pRight, { type: 'u256' }),
  ]);
  if (BigInt(gate3a.retval) !== expectedPoseidon) {
    throw new Error(
      `Poseidon MISMATCH!\ncircomlibjs: ${expectedPoseidon}\nSoroban:     ${gate3a.retval}`
    );
  }
  console.log(`Gate 3a POSEIDON EXACT MATCH: ${expectedPoseidon}`);
  console.log('Gate 3a PASS:', gate3a.explorerUrl, gate3a.metrics);

  // -------------------------------------------------------------------------
  // GATE 3b: CAP-87 FIPS-204 ML-DSA-65 Cross-Language Verification + Tamper Rejection
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 3b: CAP-87 ML-DSA-65 @noble/post-quantum <-> Soroban ===');
  const kpPq = ml_dsa65.keygen();
  const pqMsg = new TextEncoder().encode('VEIL30:GATE3:POST_QUANTUM_RFQ_QUOTE');
  const pqCtx = new TextEncoder().encode('VEIL30:QUOTE:V1');
  const tSign0 = performance.now();
  // RED LINE 2: @noble/post-quantum v0.5+ parameter order: sign(msg, secretKey, { context })
  const pqSig = ml_dsa65.sign(pqMsg, kpPq.secretKey, { context: pqCtx });
  const pqSignMs = Math.round(performance.now() - tSign0);
  const localPqOk = ml_dsa65.verify(pqSig, pqMsg, kpPq.publicKey, { context: pqCtx });
  if (!localPqOk || kpPq.publicKey.length !== 1952 || pqSig.length !== 3309) {
    throw new Error(`Local ML-DSA-65 sanity check failed: ok=${localPqOk}, pk=${kpPq.publicKey.length}, sig=${pqSig.length}`);
  }
  console.log(`ML-DSA-65 signed in ${pqSignMs}ms (pk=${kpPq.publicKey.length}B, sig=${pqSig.length}B)`);

  const gate3b = await invokeAndSend(runner, GATE_CONTRACT_ID, 'verify_ml_dsa_65', [
    xdr.ScVal.scvBytes(Buffer.from(kpPq.publicKey)),
    xdr.ScVal.scvBytes(Buffer.from(pqMsg)),
    xdr.ScVal.scvBytes(Buffer.from(pqSig)),
    xdr.ScVal.scvBytes(Buffer.from(pqCtx)),
  ]);
  if (gate3b.retval !== true) throw new Error(`Gate 3b unexpected return: ${gate3b.retval}`);
  console.log('Gate 3b ML-DSA-65 PASS:', gate3b.explorerUrl, gate3b.metrics);

  // Tamper test: flip 1 bit in signature
  const badSig = new Uint8Array(pqSig);
  badSig[100] ^= 0x01;
  const gate3bTamperErr = await simulateExpectFail(runner, GATE_CONTRACT_ID, 'verify_ml_dsa_65', [
    xdr.ScVal.scvBytes(Buffer.from(kpPq.publicKey)),
    xdr.ScVal.scvBytes(Buffer.from(pqMsg)),
    xdr.ScVal.scvBytes(Buffer.from(badSig)),
    xdr.ScVal.scvBytes(Buffer.from(pqCtx)),
  ]);
  console.log('Gate 3b TAMPER (1-bit flip in ML-DSA-65 sig) REJECTED:', gate3bTamperErr);

  // Tamper test: wrong domain separation context
  const gate3bWrongCtxErr = await simulateExpectFail(runner, GATE_CONTRACT_ID, 'verify_ml_dsa_65', [
    xdr.ScVal.scvBytes(Buffer.from(kpPq.publicKey)),
    xdr.ScVal.scvBytes(Buffer.from(pqMsg)),
    xdr.ScVal.scvBytes(Buffer.from(pqSig)),
    xdr.ScVal.scvBytes(Buffer.from(new TextEncoder().encode('VEIL30:WITHDRAW:V1'))),
  ]);
  console.log('Gate 3b TAMPER (wrong domain context) REJECTED:', gate3bWrongCtxErr);

  report.gates.gate3 = {
    status: 'PASS',
    poseidon: {
      inputs: [pLeft.toString(), pRight.toString()],
      hash: expectedPoseidon.toString(),
      txHash: gate3a.hash,
      explorerUrl: gate3a.explorerUrl,
      ledger: gate3a.ledger,
      metrics: gate3a.metrics,
    },
    mlDsa65: {
      signMs: pqSignMs,
      publicKeyBytes: kpPq.publicKey.length,
      signatureBytes: pqSig.length,
      context: 'VEIL30:QUOTE:V1',
      txHash: gate3b.hash,
      explorerUrl: gate3b.explorerUrl,
      ledger: gate3b.ledger,
      metrics: gate3b.metrics,
      tamper1BitError: gate3bTamperErr,
      tamperContextError: gate3bWrongCtxErr,
    },
  };

  // -------------------------------------------------------------------------
  // GATE 4a: CAP-84 W... Muxed Contract SAC Transfer & to_muxed_id Event
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 4a: CAP-84 W... Muxed Contract Deposit ===');
  const deskId = 1001n;
  const { wStr, scVal: muxedScVal } = encodeMuxedContractAddress(GATE_CONTRACT_ID, deskId);
  console.log(`Encoded CAP-84 W-address for desk ${deskId}: ${wStr}`);

  const gate4a = await invokeAndSend(runner, GATE_CONTRACT_ID, 'deposit_muxed', [
    Address.fromString(XLM_SAC_ID).toScVal(),
    Address.fromString(runner.publicKey()).toScVal(),
    muxedScVal,
    nativeToScVal(1_000_000n, { type: 'i128' }), // 0.1 XLM
  ]);
  console.log('Gate 4a retval:', gate4a.retval, gate4a.explorerUrl, gate4a.metrics);

  // Inspect contract events from resultMetaXdr to prove CAP-84 to_muxed_id emitted on-chain
  let muxedEventFound = null;
  const contractEvents = gate4a.events?.contractEventsXdr || [];
  for (const evList of contractEvents) {
    for (const ev of evList) {
      const body = ev.body().v0();
      const topics = body.topics().map((t) => scValToNative(t));
      const data = scValToNative(body.data());
      if (topics[0] === 'transfer' && data && typeof data === 'object' && 'to_muxed_id' in data) {
        muxedEventFound = {
          topics,
          amount: data.amount.toString(),
          to_muxed_id: data.to_muxed_id.toString(),
        };
      }
    }
  }
  // Fallback: inspect via resultMetaXdr v3/v4 if events.contractEventsXdr is empty
  if (!muxedEventFound && gate4a.resultMetaXdr) {
    const meta = gate4a.resultMetaXdr;
    const sorobanMeta = meta.v4?.()?.sorobanMeta?.() || meta.v3?.()?.sorobanMeta?.();
    const evs = sorobanMeta?.events?.() || [];
    for (const ev of evs) {
      const body = ev.body().v0();
      const topics = body.topics().map((t) => scValToNative(t));
      const data = scValToNative(body.data());
      if (topics[0] === 'transfer' && data && typeof data === 'object' && 'to_muxed_id' in data) {
        muxedEventFound = {
          topics,
          amount: data.amount.toString(),
          to_muxed_id: data.to_muxed_id.toString(),
        };
      }
    }
  }
  if (!muxedEventFound || muxedEventFound.to_muxed_id !== deskId.toString()) {
    throw new Error(`Expected CAP-84 transfer event with to_muxed_id=${deskId}, got: ${JSON.stringify(muxedEventFound)}`);
  }
  console.log('Gate 4a CAP-84 EVENT VERIFIED:', muxedEventFound);

  // -------------------------------------------------------------------------
  // GATE 4b: RedStone Live Oracle Cross-Contract Read
  // -------------------------------------------------------------------------
  console.log('\n=== GATE 4b: RedStone Testnet Live Oracle Cross-Contract Call ===');
  const gate4b = await invokeAndSend(runner, GATE_CONTRACT_ID, 'read_redstone_price', [
    Address.fromString(REDSTONE_ORACLE_ID).toScVal(),
    nativeToScVal('XLM', { type: 'string' }),
  ]);
  const priceData = {
    price: gate4b.retval.price.toString(),
    package_timestamp: gate4b.retval.package_timestamp.toString(),
    write_timestamp: gate4b.retval.write_timestamp.toString(),
    priceUsd: Number(gate4b.retval.price) / 1e8,
  };
  console.log('Gate 4b REDSTONE LIVE ORACLE PASS:', priceData, gate4b.explorerUrl, gate4b.metrics);

  report.gates.gate4 = {
    status: 'PASS',
    muxedDeposit: {
      deskId: deskId.toString(),
      muxedAddress: wStr,
      txHash: gate4a.hash,
      explorerUrl: gate4a.explorerUrl,
      ledger: gate4a.ledger,
      metrics: gate4a.metrics,
      verifiedEvent: muxedEventFound,
    },
    redstoneOracle: {
      oracleId: REDSTONE_ORACLE_ID,
      feedId: 'XLM',
      priceData,
      txHash: gate4b.hash,
      explorerUrl: gate4b.explorerUrl,
      ledger: gate4b.ledger,
      metrics: gate4b.metrics,
    },
  };

  const outPath = path.resolve('scripts/phase0/gate-report.json');
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf8');
  console.log(`\nALL 4 GATES PASSED! Report written to ${outPath}`);
}

main().catch((err) => {
  console.error('\nGATE PROBE FAILED:', err);
  process.exit(1);
});
