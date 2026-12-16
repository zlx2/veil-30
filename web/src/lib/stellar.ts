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
import type { Groth16ProofJson, Groth16VkJson } from 'snarkjs';
import deployment from '../config/testnet-deployment.json';
import { encodeG1Bytes, encodeG2Bytes, hexToBytes } from './crypto';

export const TESTNET_CONFIG = deployment;
export const NETWORK_ID = new Uint8Array(stellarHash(Buffer.from(Networks.TESTNET)));
export const sorobanServer = new rpc.Server(TESTNET_CONFIG.rpcUrl);

export interface TxMetrics {
  instructions: number;
  readBytes: number;
  writeBytes: number;
  minResourceFee: string;
}

export interface TxOutcome<T = unknown> {
  hash: string;
  explorerUrl: string;
  ledger: number;
  retval: T;
  metrics: TxMetrics;
}

export interface LiveOracleCollar {
  rawUsd8Dec: bigint;
  oracleWriteTsMs: bigint;
  oraclePackageTsMs: bigint;
  fairPrice: bigint;
  minPrice: bigint;
  maxPrice: bigint;
}

export interface LedgerTelemetry {
  sequence: number;
  closeTimeSec: number;
  protocolVersion: number;
}

export interface SettlementPublicInputsPayload {
  old_bal_root: bigint;
  asp_root: bigint;
  quote_root: bigint;
  epoch_id: bigint;
  buyer_quote_nullifier: bigint;
  seller_quote_nullifier: bigint;
  proof_min_price: bigint;
  proof_max_price: bigint;
  buyer_nullifier: bigint;
  seller_nullifier: bigint;
  new_buyer_note: bigint;
  new_seller_note: bigint;
}

export function scMapSorted(entries: [string, xdr.ScVal][]): xdr.ScVal {
  const sorted = [...entries].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return xdr.ScVal.scvMap(
    sorted.map(([k, v]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: v }))
  );
}

export function encodeVkScVal(vk: Groth16VkJson): xdr.ScVal {
  return scMapSorted([
    ['alpha', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(vk.vk_alpha_1)))],
    ['beta', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_beta_2)))],
    ['gamma', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_gamma_2)))],
    ['delta', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(vk.vk_delta_2)))],
    [
      'ic',
      xdr.ScVal.scvVec(vk.IC.map((pt) => xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(pt))))),
    ],
  ]);
}

export function encodeProofScVal(proof: Groth16ProofJson): xdr.ScVal {
  return scMapSorted([
    ['a', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(proof.pi_a)))],
    ['b', xdr.ScVal.scvBytes(Buffer.from(encodeG2Bytes(proof.pi_b)))],
    ['c', xdr.ScVal.scvBytes(Buffer.from(encodeG1Bytes(proof.pi_c)))],
  ]);
}

export function encodeSettlementPublicInputsScVal(p: SettlementPublicInputsPayload): xdr.ScVal {
  return scMapSorted([
    ['asp_root', nativeToScVal(p.asp_root, { type: 'u256' })],
    ['buyer_nullifier', nativeToScVal(p.buyer_nullifier, { type: 'u256' })],
    ['buyer_quote_nullifier', nativeToScVal(p.buyer_quote_nullifier, { type: 'u256' })],
    ['epoch_id', nativeToScVal(p.epoch_id, { type: 'u64' })],
    ['new_buyer_note', nativeToScVal(p.new_buyer_note, { type: 'u256' })],
    ['new_seller_note', nativeToScVal(p.new_seller_note, { type: 'u256' })],
    ['old_bal_root', nativeToScVal(p.old_bal_root, { type: 'u256' })],
    ['proof_max_price', nativeToScVal(p.proof_max_price, { type: 'u64' })],
    ['proof_min_price', nativeToScVal(p.proof_min_price, { type: 'u64' })],
    ['quote_root', nativeToScVal(p.quote_root, { type: 'u256' })],
    ['seller_nullifier', nativeToScVal(p.seller_nullifier, { type: 'u256' })],
    ['seller_quote_nullifier', nativeToScVal(p.seller_quote_nullifier, { type: 'u256' })],
  ]);
}

export function encodeDeskOnboardingVec(
  items: { deskId: bigint; mlDsaPk: Uint8Array }[]
): xdr.ScVal {
  return xdr.ScVal.scvVec(
    items.map((item) =>
      scMapSorted([
        ['desk_id', nativeToScVal(item.deskId, { type: 'u64' })],
        ['ml_dsa_pk', xdr.ScVal.scvBytes(Buffer.from(item.mlDsaPk))],
      ])
    )
  );
}

export function encodeMuxedContractAddress(
  contractId: string,
  deskId: bigint
): { wStr: string; scVal: xdr.ScVal } {
  const rawCid = StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(deskId);
  const wStr = StrKey.encodeMuxedContract(Buffer.concat([rawCid, idBuf]));
  return { wStr, scVal: Address.fromString(wStr).toScVal() };
}

export function encodeMuxedAccountAddress(
  pubKeyStr: string,
  muxedId: bigint
): { mStr: string; scVal: xdr.ScVal } {
  const muxed = new MuxedAccount(new Account(pubKeyStr, '0'), muxedId.toString());
  const mStr = muxed.accountId();
  return { mStr, scVal: Address.fromString(mStr).toScVal() };
}

function extractMetrics(sim: rpc.Api.SimulateTransactionSuccessResponse): TxMetrics {
  const td = (sim.transactionData as unknown as { build?: () => Record<string, unknown> })?.build?.();
  let instructions = 0;
  let readBytes = 0;
  let writeBytes = 0;
  if (td) {
    const res =
      typeof td.resources === 'function'
        ? (td.resources as () => Record<string, unknown>)()
        : (td.resources as Record<string, unknown> | undefined);
    if (res) {
      const getVal = (k: string) =>
        typeof res[k] === 'function' ? (res[k] as () => unknown)() : res[k];
      instructions = Number(getVal('instructions') ?? 0);
      readBytes = Number(getVal('diskReadBytes') ?? getVal('readBytes') ?? 0);
      writeBytes = Number(getVal('writeBytes') ?? 0);
    }
  }
  return {
    instructions,
    readBytes,
    writeBytes,
    minResourceFee: String(sim.minResourceFee ?? '0'),
  };
}

export async function fundViaFriendbot(pubKey: string): Promise<void> {
  const res = await fetch(`${TESTNET_CONFIG.friendbotUrl}?addr=${encodeURIComponent(pubKey)}`);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Friendbot error (${res.status}): ${text.slice(0, 140)}`);
  }
}

async function waitForTx(hash: string): Promise<rpc.Api.GetSuccessfulTransactionResponse> {
  for (let i = 0; i < 60; i++) {
    const resp = await sorobanServer.getTransaction(hash);
    if (resp.status === rpc.Api.GetTransactionStatus.SUCCESS) return resp;
    if (resp.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction ${hash} failed on-chain`);
    }
    await new Promise((r) => setTimeout(r, 800));
  }
  throw new Error(`Timed out waiting for Testnet tx ${hash}`);
}

/**
 * Atomically deploys and initializes an isolated Veil30Clearinghouse via Soroban __constructor.
 * Uses 24h oracle heartbeat tolerance on Testnet so RedStone Testnet intervals never stall demos.
 */
export async function deployFreshClearinghouseAtomic(
  signerKp: Keypair,
  vkJson: Groth16VkJson
): Promise<{ contractId: string; hash: string; explorerUrl: string; metrics: TxMetrics }> {
  const account = await sorobanServer.getAccount(signerKp.publicKey());
  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);
  const wasmHashBytes = hexToBytes(TESTNET_CONFIG.clearinghouseWasmHash);
  const maxOracleAge = BigInt(
    (TESTNET_CONFIG as { maxOracleAgeSec?: string }).maxOracleAgeSec || '86400'
  );

  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.createCustomContract({
        address: Address.fromString(signerKp.publicKey()),
        wasmHash: Buffer.from(wasmHashBytes),
        salt: Buffer.from(salt),
        constructorArgs: [
          Address.fromString(signerKp.publicKey()).toScVal(),
          Address.fromString(TESTNET_CONFIG.xlmSacId).toScVal(),
          Address.fromString(TESTNET_CONFIG.tustbTokenId).toScVal(),
          Address.fromString(TESTNET_CONFIG.redstoneOracleId).toScVal(),
          nativeToScVal('XLM', { type: 'string' }),
          nativeToScVal(0, { type: 'u32' }),
          nativeToScVal(500, { type: 'u32' }),
          nativeToScVal(maxOracleAge, { type: 'u64' }),
          nativeToScVal(BigInt(TESTNET_CONFIG.minDepositAmount || '10000000'), { type: 'i128' }),
          encodeVkScVal(vkJson),
        ],
      })
    )
    .setTimeout(60)
    .build();

  const sim = await sorobanServer.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Atomic deploy simulation failed: ${sim.error}`);
  }
  const metrics = extractMetrics(sim);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signerKp);

  const sent = await sorobanServer.sendTransaction(prepared);
  if (sent.status === 'ERROR') throw new Error('createCustomContract send error');
  const confirmed = await waitForTx(sent.hash);
  const contractId = String(scValToNative(confirmed.returnValue!));
  return {
    contractId,
    hash: sent.hash,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    metrics,
  };
}

export async function invokeContractSend<T = unknown>(
  signerKp: Keypair,
  contractId: string,
  method: string,
  args: xdr.ScVal[]
): Promise<TxOutcome<T>> {
  const account = await sorobanServer.getAccount(signerKp.publicKey());
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await sorobanServer.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for ${method}: ${sim.error}`);
  }
  const metrics = extractMetrics(sim);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signerKp);

  const sent = await sorobanServer.sendTransaction(prepared);
  if (sent.status === 'ERROR') throw new Error(`sendTransaction ERROR for ${method}`);
  const confirmed = await waitForTx(sent.hash);
  const retval = confirmed.returnValue ? (scValToNative(confirmed.returnValue) as T) : (null as T);
  return {
    hash: sent.hash,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    ledger: confirmed.ledger,
    retval,
    metrics,
  };
}

export async function simulateContractRead<T = unknown>(
  contractId: string,
  method: string,
  args: xdr.ScVal[],
  sourcePublicKey?: string
): Promise<T> {
  const dummyPub = sourcePublicKey || Keypair.random().publicKey();
  const fakeAccount = {
    accountId: () => dummyPub,
    sequenceNumber: () => '0',
    incrementSequenceNumber: () => {},
  };
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(fakeAccount as never, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await sorobanServer.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read failed for ${method}: ${sim.error}`);
  }
  return scValToNative(sim.result!.retval) as T;
}

export async function simulateExpectOnChainRejection(
  signerPublicKey: string | null,
  contractId: string,
  method: string,
  args: xdr.ScVal[]
): Promise<{ rejected: boolean; error: string }> {
  const dummyPub = signerPublicKey || Keypair.random().publicKey();
  const fakeAccount = {
    accountId: () => dummyPub,
    sequenceNumber: () => '0',
    incrementSequenceNumber: () => {},
  };
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(fakeAccount as never, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await sorobanServer.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    return { rejected: true, error: sim.error };
  }
  return { rejected: false, error: 'UNEXPECTED_SUCCESS' };
}

export async function fetchLiveRedStoneCollar(
  clearinghouseId: string = TESTNET_CONFIG.referenceClearinghouseId
): Promise<LiveOracleCollar> {
  const raw = await simulateContractRead<{
    raw_oracle_price: bigint;
    oracle_write_ts_ms: bigint;
    oracle_package_ts_ms: bigint;
    fair_price: bigint;
    min_price: bigint;
    max_price: bigint;
  }>(clearinghouseId, 'get_live_collar', []);
  return {
    rawUsd8Dec: BigInt(raw.raw_oracle_price),
    oracleWriteTsMs: BigInt(raw.oracle_write_ts_ms),
    oraclePackageTsMs: BigInt(raw.oracle_package_ts_ms ?? raw.oracle_write_ts_ms),
    fairPrice: BigInt(raw.fair_price),
    minPrice: BigInt(raw.min_price),
    maxPrice: BigInt(raw.max_price),
  };
}

export async function fetchLatestLedgerTelemetry(): Promise<LedgerTelemetry> {
  const latest = (await sorobanServer.getLatestLedger()) as unknown as {
    sequence: number | string;
    protocolVersion: number | string;
    closeTime?: number | string;
  };
  const closeTimeSec =
    latest.closeTime !== undefined && Number(latest.closeTime) > 0
      ? Number(latest.closeTime)
      : Math.floor(Date.now() / 1000);
  return {
    sequence: Number(latest.sequence),
    closeTimeSec,
    protocolVersion: Number(latest.protocolVersion),
  };
}
