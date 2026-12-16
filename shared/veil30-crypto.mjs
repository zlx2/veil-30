// VEIL-30 Shared Cryptographic Primitives (v3 Hardened Canonical Specification)
// Guaranteed 100% bit-for-bit aligned with:
//   - circuits/DarkRFQSettle.circom (BAL_DEPTH=10, ASP_DEPTH=10, QUOTE_DEPTH=6)
//   - contracts/clearinghouse (Soroban Protocol 30: CAP-75 Poseidon, CAP-87 ML-DSA-65, CAP-84 W...)

export const BAL_TREE_DEPTH = 10;
export const ASP_TREE_DEPTH = 10;
export const QUOTE_TREE_DEPTH = 6;
export const POST_TRADE_NOTE_NONCE = 1n;
export const PRICE_SCALE = 10_000_000n;
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const CTX_QUOTE = 'VEIL30:QUOTE:V3';
export const CTX_CANCEL = 'VEIL30:CANCEL:V3';
export const CTX_WITHDRAW = 'VEIL30:WITHDRAW:V3';

export function bigIntToBeBytes(val, byteLen = 32) {
  const n = BigInt(val);
  if (n < 0n) throw new Error('Negative BigInt not supported for unsigned BE bytes');
  const hex = n.toString(16).padStart(byteLen * 2, '0');
  if (hex.length > byteLen * 2) {
    throw new Error(`Value ${n} exceeds ${byteLen} bytes`);
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBigIntBe(bytes) {
  let acc = 0n;
  for (const b of bytes) {
    acc = (acc << 8n) | BigInt(b);
  }
  return acc;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export async function computePkHash(mlDsaPkBytes, sha256Fn) {
  if (mlDsaPkBytes.length !== 1952) {
    throw new Error(`Expected 1952-byte ML-DSA-65 public key, got ${mlDsaPkBytes.length}`);
  }
  const digest = await sha256Fn(mlDsaPkBytes);
  const truncated = new Uint8Array(32);
  truncated[0] = 0;
  truncated.set(digest.slice(1, 32), 1);
  return bytesToBigIntBe(truncated);
}

export function createPoseidonOps(poseidon) {
  const F = poseidon.F;

  function hash2(left, right) {
    return BigInt(F.toObject(poseidon([BigInt(left), BigInt(right)])));
  }

  function hash6(a, b, c, d, e, f) {
    return BigInt(
      F.toObject(poseidon([BigInt(a), BigInt(b), BigInt(c), BigInt(d), BigInt(e), BigInt(f)]))
    );
  }

  function aspLeaf(deskId, pkHash) {
    return hash2(deskId, pkHash);
  }

  // Hiding salt commitment: H2(noteSecret, noteNonce)
  function saltCommitment(noteSecret, noteNonce) {
    return hash2(noteSecret, noteNonce);
  }

  // Shielded note commitment: H2(H2(deskId, quoteBal), H2(baseBal, saltComm))
  function noteCommitment(deskId, quoteBal, baseBal, saltComm) {
    return hash2(hash2(deskId, quoteBal), hash2(baseBal, saltComm));
  }

  // Unlinkable note-bound spending nullifier: H2(H2(deskId, noteSecret), noteComm)
  function noteNullifier(deskId, noteSecret, noteComm) {
    return hash2(hash2(deskId, noteSecret), noteComm);
  }

  // Deterministic post-trade note secret: H2(oldNoteSecret, bodySalt)
  function deriveNextNoteSecret(oldNoteSecret, bodySalt) {
    return hash2(oldNoteSecret, bodySalt);
  }

  // Post-trade salt commitment uses nonce = 1: H2(newNoteSecret, 1)
  function deriveNextSaltComm(newNoteSecret) {
    return saltCommitment(newNoteSecret, POST_TRADE_NOTE_NONCE);
  }

  // Quote body commitment: Poseidon(6)(side, limitPrice, size, bodySalt, cancelSecret, epochId)
  function quoteBodyCommitment(side, limitPrice, size, bodySalt, cancelSecret, epochId) {
    return hash6(side, limitPrice, size, bodySalt, cancelSecret, epochId);
  }

  // Ownership- and epoch-bound quote commitment: H2(H2(deskId, epochId), quoteBodyComm)
  function boundQuoteCommitment(deskId, epochId, quoteBodyComm) {
    return hash2(hash2(deskId, epochId), quoteBodyComm);
  }

  // Quote nullifier: H2(boundQuoteComm, cancelSecret)
  function quoteNullifier(boundQuoteComm, cancelSecret) {
    return hash2(boundQuoteComm, cancelSecret);
  }

  function fullBoundQuoteCommitment(
    deskId,
    side,
    limitPrice,
    size,
    bodySalt,
    cancelSecret,
    epochId
  ) {
    return boundQuoteCommitment(
      deskId,
      epochId,
      quoteBodyCommitment(side, limitPrice, size, bodySalt, cancelSecret, epochId)
    );
  }

  return {
    hash2,
    hash6,
    aspLeaf,
    saltCommitment,
    noteCommitment,
    noteNullifier,
    deriveNextNoteSecret,
    deriveNextSaltComm,
    quoteBodyCommitment,
    boundQuoteCommitment,
    quoteNullifier,
    fullBoundQuoteCommitment,
  };
}

export class PoseidonMerkleTree {
  constructor(depth, hash2) {
    this.depth = depth;
    this.hash2 = hash2;
    this.capacity = 1 << depth;
    this.zeros = new Array(depth + 1);
    this.zeros[0] = 0n;
    for (let i = 0; i < depth; i++) {
      this.zeros[i + 1] = hash2(this.zeros[i], this.zeros[i]);
    }
    this.leaves = [];
  }

  insert(leaf) {
    if (this.leaves.length >= this.capacity) {
      throw new Error(`Merkle tree full (capacity=${this.capacity})`);
    }
    const idx = this.leaves.length;
    this.leaves.push(BigInt(leaf));
    return { index: idx, root: this.root() };
  }

  update(index, newLeaf) {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(`Leaf index ${index} out of range (len=${this.leaves.length})`);
    }
    this.leaves[index] = BigInt(newLeaf);
    return { index, root: this.root() };
  }

  _buildLevels() {
    const levels = [this.leaves.slice()];
    for (let d = 0; d < this.depth; d++) {
      const prev = levels[d];
      const nextLen = Math.ceil(prev.length / 2);
      const next = [];
      for (let i = 0; i < nextLen; i++) {
        const left = prev[i * 2];
        const right = i * 2 + 1 < prev.length ? prev[i * 2 + 1] : this.zeros[d];
        next.push(this.hash2(left, right));
      }
      levels.push(next);
    }
    return levels;
  }

  root() {
    if (this.leaves.length === 0) return this.zeros[this.depth];
    return this._buildLevels()[this.depth][0];
  }

  proof(index) {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(`Leaf index ${index} out of range (len=${this.leaves.length})`);
    }
    const levels = this._buildLevels();
    const pathElements = [];
    const pathIndices = [];
    let curIdx = index;
    for (let d = 0; d < this.depth; d++) {
      const isRight = curIdx & 1;
      const siblingIdx = isRight ? curIdx - 1 : curIdx + 1;
      const sibling = siblingIdx < levels[d].length ? levels[d][siblingIdx] : this.zeros[d];
      pathElements.push(sibling);
      pathIndices.push(isRight);
      curIdx >>= 1;
    }
    return {
      leaf: this.leaves[index],
      root: this.root(),
      pathElements,
      pathIndices,
    };
  }
}

export function encodeG1Bytes(pt) {
  return concatBytes(bigIntToBeBytes(pt[0], 32), bigIntToBeBytes(pt[1], 32));
}

export function encodeG2Bytes(pt) {
  return concatBytes(
    bigIntToBeBytes(pt[0][1], 32),
    bigIntToBeBytes(pt[0][0], 32),
    bigIntToBeBytes(pt[1][1], 32),
    bigIntToBeBytes(pt[1][0], 32)
  );
}

export function buildCommitQuoteMessage(
  networkIdBytes,
  contractStrkey,
  epochId,
  deskId,
  quoteBodyComm
) {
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
  networkIdBytes,
  contractStrkey,
  epochId,
  deskId,
  quoteBodyComm,
  cancelSecret
) {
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
  networkIdBytes,
  contractStrkey,
  toAddressStrkey,
  toMuxedId,
  deskId,
  quoteBal,
  baseBal,
  noteSecret,
  noteNonce
) {
  const enc = new TextEncoder();
  const hasId = toMuxedId !== null && toMuxedId !== undefined ? 1 : 0;
  const muxedIdVal = hasId ? BigInt(toMuxedId) : 0n;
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
