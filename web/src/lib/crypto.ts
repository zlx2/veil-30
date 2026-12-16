import type { PoseidonFn } from 'circomlibjs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { hash as stellarSha256 } from '@stellar/stellar-sdk';

export const BAL_TREE_DEPTH = 10;
export const ASP_TREE_DEPTH = 10;
export const QUOTE_TREE_DEPTH = 6;
export const POST_TRADE_NOTE_NONCE = 1n;
export const PRICE_SCALE = 10_000_000n;
export const CTX_QUOTE = 'VEIL30:QUOTE:V3';
export const CTX_CANCEL = 'VEIL30:CANCEL:V3';
export const CTX_WITHDRAW = 'VEIL30:WITHDRAW:V3';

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

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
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

/**
 * Encrypts a compact settlement recovery memo (<= 96 bytes: 12B IV || ciphertext || 16B GCM tag)
 * using WebCrypto AES-256-GCM keyed by SHA-256(secretSeedHex) so desks can recover
 * post-trade balances from on-chain RfqSettledEvent history without coordinator storage.
 */
export async function encryptSettlementMemo(
  secretSeedHex: string,
  payloadObj: Record<string, string>
): Promise<Uint8Array> {
  const keyBytes = new Uint8Array(stellarSha256(Buffer.from(secretSeedHex, 'utf8')));
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));

  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
      'encrypt',
    ]);
    const ctWithTag = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
    );
    const packed = concatBytes(iv, ctWithTag);
    if (packed.length > 96) {
      throw new Error(`Encrypted memo exceeded 96 bytes (${packed.length})`);
    }
    return packed;
  }

  // Fallback for non-secure HTTP contexts without crypto.subtle: deterministic XOR stream + 16B MAC
  const mask = new Uint8Array(
    stellarSha256(Buffer.from(concatBytes(keyBytes, iv)))
  );
  const ct = new Uint8Array(plaintext.length);
  for (let i = 0; i < plaintext.length; i++) {
    ct[i] = plaintext[i] ^ mask[i % mask.length];
  }
  const tag = new Uint8Array(stellarSha256(Buffer.from(concatBytes(keyBytes, iv, ct)))).slice(0, 16);
  return concatBytes(iv, ct, tag);
}

export interface PoseidonOps {
  hash2(left: bigint, right: bigint): bigint;
  hash6(a: bigint, b: bigint, c: bigint, d: bigint, e: bigint, f: bigint): bigint;
  aspLeaf(deskId: bigint, pkHash: bigint): bigint;
  saltCommitment(noteSecret: bigint, noteNonce: bigint): bigint;
  noteCommitment(deskId: bigint, quoteBal: bigint, baseBal: bigint, saltComm: bigint): bigint;
  noteNullifier(deskId: bigint, noteSecret: bigint, noteComm: bigint): bigint;
  deriveNextNoteSecret(oldNoteSecret: bigint, bodySalt: bigint): bigint;
  deriveNextSaltComm(newNoteSecret: bigint): bigint;
  quoteBodyCommitment(
    side: bigint,
    limitPrice: bigint,
    size: bigint,
    bodySalt: bigint,
    cancelSecret: bigint,
    epochId: bigint
  ): bigint;
  boundQuoteCommitment(deskId: bigint, epochId: bigint, quoteBodyComm: bigint): bigint;
  quoteNullifier(boundQuoteComm: bigint, cancelSecret: bigint): bigint;
}

export async function createBrowserPoseidonOps(): Promise<PoseidonOps> {
  const poseidon = await getPoseidon();
  const F = poseidon.F;
  const hash2 = (left: bigint, right: bigint): bigint =>
    BigInt(F.toObject(poseidon([left, right])));
  const hash6 = (
    a: bigint,
    b: bigint,
    c: bigint,
    d: bigint,
    e: bigint,
    f: bigint
  ): bigint => BigInt(F.toObject(poseidon([a, b, c, d, e, f])));

  const saltCommitment = (noteSecret: bigint, noteNonce: bigint) => hash2(noteSecret, noteNonce);

  return {
    hash2,
    hash6,
    aspLeaf: (deskId, pkHash) => hash2(deskId, pkHash),
    saltCommitment,
    noteCommitment: (deskId, quoteBal, baseBal, saltComm) =>
      hash2(hash2(deskId, quoteBal), hash2(baseBal, saltComm)),
    noteNullifier: (deskId, noteSecret, noteComm) => hash2(hash2(deskId, noteSecret), noteComm),
    deriveNextNoteSecret: (oldNoteSecret, bodySalt) => hash2(oldNoteSecret, bodySalt),
    deriveNextSaltComm: (newNoteSecret) => saltCommitment(newNoteSecret, POST_TRADE_NOTE_NONCE),
    quoteBodyCommitment: (side, limitPrice, size, bodySalt, cancelSecret, epochId) =>
      hash6(side, limitPrice, size, bodySalt, cancelSecret, epochId),
    boundQuoteCommitment: (deskId, epochId, quoteBodyComm) =>
      hash2(hash2(deskId, epochId), quoteBodyComm),
    quoteNullifier: (boundQuoteComm, cancelSecret) => hash2(boundQuoteComm, cancelSecret),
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

export function buildCancelQuoteMessage(
  networkIdBytes: Uint8Array,
  contractStrkey: string,
  epochId: bigint,
  deskId: bigint,
  quoteBodyComm: bigint,
  cancelSecret: bigint
): Uint8Array {
  const enc = new TextEncoder();
  return concatBytes(
    networkIdBytes,
    enc.encode(contractStrkey),
    bigIntToBeBytes(epochId, 8),
    bigIntToBeBytes(deskId, 8),
    bigIntToBeBytes(quoteBodyComm, 32),
    bigIntToBeBytes(cancelSecret, 32)
  );
}

export function buildWithdrawMessage(
  networkIdBytes: Uint8Array,
  contractStrkey: string,
  toAddressStrkey: string,
  toMuxedId: bigint | null,
  deskId: bigint,
  quoteBal: bigint,
  baseBal: bigint,
  noteSecret: bigint,
  noteNonce: bigint
): Uint8Array {
  const enc = new TextEncoder();
  const hasId = toMuxedId !== null ? 1 : 0;
  const muxedIdVal = toMuxedId !== null ? toMuxedId : 0n;
  return concatBytes(
    networkIdBytes,
    enc.encode(contractStrkey),
    enc.encode(toAddressStrkey),
    new Uint8Array([hasId]),
    bigIntToBeBytes(muxedIdVal, 8),
    bigIntToBeBytes(deskId, 8),
    bigIntToBeBytes(quoteBal, 16),
    bigIntToBeBytes(baseBal, 16),
    bigIntToBeBytes(noteSecret, 32),
    bigIntToBeBytes(noteNonce, 32)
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
  const signMs = Math.max(1, Math.round((performance.now() - t0) * 10) / 10);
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

export function formatAgeCompact(ageSec: number): string {
  if (ageSec < 60) return `${ageSec}s ago`;
  if (ageSec < 3600) return `${Math.floor(ageSec / 60)}m ago`;
  const h = Math.floor(ageSec / 3600);
  const m = Math.floor((ageSec % 3600) / 60);
  return m > 0 ? `${h}h ${m}m ago` : `${h}h ago`;
}
