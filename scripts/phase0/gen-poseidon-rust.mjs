import fs from 'node:fs';
import path from 'node:path';
import poseidonConstants from '../../node_modules/circomlibjs/src/poseidon_constants.js';

// Extract circomlib Poseidon(2) constants: t = 3 (index t - 2 = 1)
// N_ROUNDS_F = 8, N_ROUNDS_P[1] = 57 -> total 65 rounds!
// Wait: let's double check circomlibjs N_ROUNDS_P array!
// In circomlibjs/src/poseidon_reference.js:
// N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]
// t = inputs.length + 1 -> for 2 inputs, t = 3 -> t - 2 = 1 -> N_ROUNDS_P[1] = 57!
// Total rounds = 8 + 57 = 65 -> C[1].length = 65 * 3 = 195!

const t = 3;
const idx = t - 2; // 1
const roundsF = 8;
const roundsP = 57;
const totalRounds = roundsF + roundsP;

const rawC = poseidonConstants.C[idx];
const rawM = poseidonConstants.M[idx];

if (rawC.length !== totalRounds * t) {
  throw new Error(`Unexpected C[${idx}] length: ${rawC.length}, expected ${totalRounds * t}`);
}
if (rawM.length !== t || rawM.some((row) => row.length !== t)) {
  throw new Error(`Unexpected M[${idx}] shape`);
}

function hexToBe32(hexStr) {
  const n = BigInt(hexStr);
  const hex = n.toString(16).padStart(64, '0');
  const bytes = [];
  for (let i = 0; i < 64; i += 2) {
    bytes.push(`0x${hex.slice(i, i + 2)}`);
  }
  return `[${bytes.join(', ')}]`;
}

let out = `// AUTO-GENERATED from circomlibjs/src/poseidon_constants.js (BN254, t=3, Poseidon(2)).
// DO NOT EDIT BY HAND.
// Parameters: field="BN254", t=3, d=5, rounds_f=8, rounds_p=57 (65 total rounds).

pub const POSEIDON_T3_ROUNDS_F: u32 = ${roundsF};
pub const POSEIDON_T3_ROUNDS_P: u32 = ${roundsP};
pub const POSEIDON_T3_TOTAL_ROUNDS: usize = ${totalRounds};

pub const POSEIDON_T3_MDS: [[[u8; 32]; 3]; 3] = [\n`;

for (let i = 0; i < t; i++) {
  out += '    [\n';
  for (let j = 0; j < t; j++) {
    out += `        ${hexToBe32(rawM[i][j])},\n`;
  }
  out += '    ],\n';
}
out += '];\n\n';

out += `pub const POSEIDON_T3_RC: [[[u8; 32]; 3]; ${totalRounds}] = [\n`;
for (let r = 0; r < totalRounds; r++) {
  out += '    [\n';
  for (let i = 0; i < t; i++) {
    out += `        ${hexToBe32(rawC[r * t + i])},\n`;
  }
  out += '    ],\n';
}
out += '];\n';

const outPath = path.resolve('D:/projects/personal/veil-30/contracts/gate_probe/src/poseidon_t3.rs');
fs.writeFileSync(outPath, out, 'utf8');
console.log(`Wrote ${outPath} (${out.length} bytes)`);
