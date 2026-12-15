import type { PoseidonFn } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { hash as stellarSha256 } from '@stellar/stellar-sdk';

export const BAL_TREE_DEPTH = 8;
export const ASP_TREE_DEPTH = 4;
export const QUOTE_TREE_DEPTH = 4;
export const PRICE_SCALE = 10_000_000n;
export const CTX_QUOTE = 'VEIL30:QUOTE:V1';
export const CTX_CANCEL = 'VEIL30:CANCEL:V1';
export const CTX_WITHDRAW = 'VEIL30:WITHDRAW:V1';

let cachedPoseidon: PoseidonFn | null = null;

export async function getPoseidon(): Promise<PoseidonFn> {
  if (!cachedPoseidon) {
    const { buildPoseidon } = await import('circomlibjs');
    cachedPoseidon = await buildPoseidon();
  }
  return cachedPoseidon;
}

export function bigIntToBeBytes(val: bigint | number, byteLen = 32): Uint8Array {
  const n = BigInt(val);
  if (n < 0n) throw new Error('Negative BigInt not supported');
  const hex = n.toString(16).padStart(byteLen * 2, '0');
  if (hex.length > byteLen * 2) throw new Error(`Value exceeds ${byteLen} bytes`);
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBigIntBe(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (const b of bytes) {
    acc = (acc << 8n) | BigInt(b);
  }
  return acc;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function randomFieldSalt(): bigint {
  const buf = new Uint8Array(31);
  crypto.getRandomValues(buf);
  const n = bytesToBigIntBe(buf);
  return n === 0n ? 1n : n;
}

export function computePkHash(mlDsaPkBytes: Uint8Array): bigint {
  if (mlDsaPkBytes.length !== 1952) {
    throw new Error(`Expected 1952-byte ML-DSA-65 public key, got ${mlDsaPkBytes.length}`);
  }
  const digest = new Uint8Array(stellarSha256(Buffer.from(mlDsaPkBytes)));
  const truncated = new Uint8Array(32);
  truncated[0] = 0;
  truncated.set(digest.slice(1, 32), 1);
  return bytesToBigIntBe(truncated);
}

export interface PoseidonOps {
  hash2(left: bigint, right: bigint): bigint;
  hash5(a: bigint, b: bigint, c: bigint, d: bigint, e: bigint): bigint;
  aspLeaf(deskId: bigint, pkHash: bigint): bigint;
  noteCommitment(deskId: bigint, quoteBal: bigint, baseBal: bigint, noteSalt: bigint): bigint;
  noteNullifier(deskId: bigint, noteSalt: bigint, noteComm: bigint): bigint;
  deriveNextNoteSalt(oldNoteSalt: bigint, quoteSalt: bigint): bigint;
  quoteBodyCommitment(
    side: bigint,
    limitPrice: bigint,
    size: bigint,
    quoteSalt: bigint,
    epochId: bigint
  ): bigint;
  boundQuoteCommitment(deskId: bigint, quoteBodyComm: bigint): bigint;
  quoteNullifier(boundQuoteComm: bigint, quoteSalt: bigint): bigint;
}

export async function createBrowserPoseidonOps(): Promise<PoseidonOps> {
  const poseidon = await getPoseidon();
  const F = poseidon.F;
  const hash2 = (left: bigint, right: bigint): bigint =>
    BigInt(F.toObject(poseidon([left, right])));
  const hash5 = (a: bigint, b: bigint, c: bigint, d: bigint, e: bigint): bigint =>
    BigInt(F.toObject(poseidon([a, b, c, d, e])));

  return {
    hash2,
    hash5,
    aspLeaf: (deskId, pkHash) => hash2(deskId, pkHash),
    noteCommitment: (deskId, quoteBal, baseBal, noteSalt) =>
      hash2(hash2(deskId, quoteBal), hash2(baseBal, noteSalt)),
    noteNullifier: (deskId, noteSalt, noteComm) => hash2(hash2(deskId, noteSalt), noteComm),
    deriveNextNoteSalt: (oldNoteSalt, quoteSalt) => hash2(oldNoteSalt, quoteSalt),
    quoteBodyCommitment: (side, limitPrice, size, quoteSalt, epochId) =>
      hash5(side, limitPrice, size, quoteSalt, epochId),
    boundQuoteCommitment: (deskId, quoteBodyComm) => hash2(deskId, quoteBodyComm),
    quoteNullifier: (boundQuoteComm, quoteSalt) => hash2(boundQuoteComm, quoteSalt),
  };
}

export class PoseidonMerkleTree {
  readonly depth: number;
  readonly capacity: number;
  readonly zeros: bigint[];
  leaves: bigint[] = [];
  private hash2: (l: bigint, r: bigint) => bigint;

  constructor(depth: number, hash2: (l: bigint, r: bigint) => bigint) {
    this.depth = depth;
    this.hash2 = hash2;
    this.capacity = 1 << depth;
    this.zeros = new Array<bigint>(depth + 1);
    this.zeros[0] = 0n;
    for (let i = 0; i < depth; i++) {
      this.zeros[i + 1] = hash2(this.zeros[i], this.zeros[i]);
    }
  }

  insert(leaf: bigint): { index: number; root: bigint } {
    if (this.leaves.length >= this.capacity) throw new Error('Merkle tree full');
    const index = this.leaves.length;
    this.leaves.push(leaf);
    return { index, root: this.root() };
  }

  private buildLevels(): bigint[][] {
    const levels: bigint[][] = [this.leaves.slice()];
    for (let d = 0; d < this.depth; d++) {
      const prev = levels[d];
      const nextLen = Math.ceil(prev.length / 2);
      const next: bigint[] = [];
      for (let i = 0; i < nextLen; i++) {
        const left = prev[i * 2];
        const right = i * 2 + 1 < prev.length ? prev[i * 2 + 1] : this.zeros[d];
        next.push(this.hash2(left, right));
      }
      levels.push(next);
    }
    return levels;
  }

  root(): bigint {
    if (this.leaves.length === 0) return this.zeros[this.depth];
    return this.buildLevels()[this.depth][0];
  }

  proof(index: number): {
    leaf: bigint;
    root: bigint;
    pathElements: bigint[];
    pathIndices: number[];
  } {
    const levels = this.buildLevels();
    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];
    let curIdx = index;
    for (let d = 0; d < this.depth; d++) {
      const isRight = curIdx & 1;
      const siblingIdx = isRight ? curIdx - 1 : curIdx + 1;
      const sibling = siblingIdx < levels[d].length ? levels[d][siblingIdx] : this.zeros[d];
      pathElements.push(sibling);
      pathIndices.push(isRight);
      curIdx >>= 1;
    }
    return { leaf: this.leaves[index], root: this.root(), pathElements, pathIndices };
  }
}

export function encodeG1Bytes(pt: [string, string, string]): Uint8Array {
  return concatBytes(bigIntToBeBytes(BigInt(pt[0]), 32), bigIntToBeBytes(BigInt(pt[1]), 32));
}

export function encodeG2Bytes(
  pt: [[string, string], [string, string], [string, string]]
): Uint8Array {
  return concatBytes(
    bigIntToBeBytes(BigInt(pt[0][1]), 32),
    bigIntToBeBytes(BigInt(pt[0][0]), 32),
    bigIntToBeBytes(BigInt(pt[1][1]), 32),
    bigIntToBeBytes(BigInt(pt[1][0]), 32)
  );
}

export function buildCommitQuoteMessage(
  networkIdBytes: Uint8Array,
  contractStrkey: string,
  epochId: bigint,
  deskId: bigint,
  quoteBodyComm: bigint
): Uint8Array {
  const enc = new TextEncoder();
  return concatBytes(
    networkIdBytes,
    enc.encode(contractStrkey),
    bigIntToBeBytes(epochId, 8),
    bigIntToBeBytes(deskId, 8),
    bigIntToBeBytes(quoteBodyComm, 32)
  );
}

export function buildWithdrawMessage(
  networkIdBytes: Uint8Array,
  contractStrkey: string,
  toStrkey: string,
  deskId: bigint,
  quoteBal: bigint,
  baseBal: bigint,
  noteSalt: bigint
): Uint8Array {
  const enc = new TextEncoder();
  return concatBytes(
    networkIdBytes,
    enc.encode(contractStrkey),
    enc.encode(toStrkey),
    bigIntToBeBytes(deskId, 8),
    bigIntToBeBytes(quoteBal, 16),
    bigIntToBeBytes(baseBal, 16),
    bigIntToBeBytes(noteSalt, 32)
  );
}

export interface MlDsaKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  pkHash: bigint;
}

export function generateMlDsa65Keypair(): { kp: MlDsaKeypair; keygenMs: number } {
  const t0 = performance.now();
  const { publicKey, secretKey } = ml_dsa65.keygen();
  const keygenMs = Math.max(1, Math.round(performance.now() - t0));
  return {
    kp: { publicKey, secretKey, pkHash: computePkHash(publicKey) },
    keygenMs,
  };
}

export function signMlDsa65(
  msg: Uint8Array,
  secretKey: Uint8Array,
  contextStr: string
): { signature: Uint8Array; signMs: number } {
  const t0 = performance.now();
  const ctx = new TextEncoder().encode(contextStr);
  const signature = ml_dsa65.sign(msg, secretKey, { context: ctx });
  const signMs = Math.max(1, Math.round(performance.now() - t0));
  return { signature, signMs };
}

export function formatShortHex(val: bigint | string, chars = 6): string {
  let hex: string;
  if (typeof val === 'bigint') {
    hex = `0x${val.toString(16).padStart(64, '0')}`;
  } else if (/^\d+$/.test(val)) {
    hex = `0x${BigInt(val).toString(16).padStart(64, '0')}`;
  } else {
    hex = val;
  }
  if (hex.length <= chars * 2 + 4) return hex;
  return `${hex.slice(0, chars + 2)}…${hex.slice(-chars)}`;
}

export function formatFixed7(val: bigint, decimals = 4): string {
  return (Number(val) / 1e7).toFixed(decimals);
}
