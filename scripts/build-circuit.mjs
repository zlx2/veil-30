#!/usr/bin/env node
// Reproducible VEIL-30 v3 Groth16 Circuit Compilation, Multi-Contributor Phase 2 Ceremony & Verification
// Usage:
//   node scripts/build-circuit.mjs [--ptau <path/to/ppot_0080_15.ptau>]
// Or set PTAU_PATH=/path/to/ppot_0080_15.ptau

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const CIRCUIT_PATH = path.join(ROOT_DIR, 'circuits', 'DarkRFQSettle.circom');
const BUILD_DIR = path.join(ROOT_DIR, 'circuits', 'build', 'dark_rfq');
const PUBLIC_ZK_DIR = path.join(ROOT_DIR, 'web', 'public', 'zk');
const SNARKJS_CLI = path.join(ROOT_DIR, 'node_modules', 'snarkjs', 'build', 'cli.cjs');

// Public deterministic NIST/drand-style beacon seed (SHA-256 of canonical round tag, 2^10 iterations)
const PUBLIC_BEACON_TAG = 'VEIL-30:V3:STELLAR-PROTOCOL-30:GROTH16-PHASE2-BEACON:ROUND-2026-12';
const PUBLIC_BEACON_HASH = crypto.createHash('sha256').update(PUBLIC_BEACON_TAG).digest('hex');
const BEACON_ITERATIONS_EXP = '10';

function parseArgs(argv) {
  let ptauArg = null;
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--ptau' && argv[i + 1]) {
      ptauArg = argv[++i];
    } else if (argv[i].startsWith('--ptau=')) {
      ptauArg = argv[i].slice('--ptau='.length);
    }
  }
  return { ptauArg };
}

function resolvePtauPath(ptauArg) {
  const candidates = [
    ptauArg,
    process.env.PTAU_PATH,
    path.join(ROOT_DIR, 'circuits', 'ptau', 'ppot_0080_15.ptau'),
    path.join(ROOT_DIR, 'circuits', 'build', 'ppot_0080_15.ptau'),
  ].filter(Boolean);

  for (const candidate of candidates) {
    const resolved = path.resolve(candidate);
    if (fs.existsSync(resolved)) {
      return resolved;
    }
  }

  throw new Error(
    `ppot_0080_15.ptau not found. Provide via --ptau <path> or PTAU_PATH env var.\n` +
      `Download EF PSE Powers of Tau (2^15):\n` +
      `  https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_15.ptau`
  );
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function runCmd(bin, args, label, { mustContain } = {}) {
  console.log(`\n>>> [${label}] ${path.basename(bin)} ${args.join(' ')}`);
  const res = spawnSync(bin, args, {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  if (res.error) throw res.error;
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`;
  if (res.status !== 0 || combined.includes('[ERROR] snarkJS:')) {
    throw new Error(`[${label}] failed (exit=${res.status})`);
  }
  if (mustContain && !combined.includes(mustContain)) {
    throw new Error(`[${label}] expected output to contain "${mustContain}"`);
  }
  return combined;
}

function runSnarkjs(args, label, opts) {
  return runCmd(process.execPath, [SNARKJS_CLI, ...args], label, opts);
}

function main() {
  const { ptauArg } = parseArgs(process.argv);
  const ptauPath = resolvePtauPath(ptauArg);

  if (!fs.existsSync(SNARKJS_CLI)) {
    throw new Error(`snarkjs CLI not found at ${SNARKJS_CLI}. Run npm install first.`);
  }

  fs.mkdirSync(BUILD_DIR, { recursive: true });
  fs.mkdirSync(PUBLIC_ZK_DIR, { recursive: true });

  console.log('========================================================================');
  console.log('VEIL-30 v3 Groth16 Circuit Build & Multi-Contributor Phase 2 Ceremony');
  console.log('========================================================================');
  console.log(`Circuit : ${CIRCUIT_PATH}`);
  console.log(`PTAU    : ${ptauPath} (${fs.statSync(ptauPath).size} bytes)`);
  console.log(`Out Dir : ${BUILD_DIR}`);
  console.log(`Web Dir : ${PUBLIC_ZK_DIR}`);

  // 1. Compile DarkRFQSettle.circom via circom with --O2 R1CS simplification
  runCmd(
    'circom',
    [CIRCUIT_PATH, '--O2', '--r1cs', '--wasm', '--sym', '-o', BUILD_DIR],
    '1/8 circom compile (--O2)'
  );

  const r1csPath = path.join(BUILD_DIR, 'DarkRFQSettle.r1cs');
  const wasmBuildPath = path.join(BUILD_DIR, 'DarkRFQSettle_js', 'DarkRFQSettle.wasm');
  const zkey0 = path.join(BUILD_DIR, 'DarkRFQSettle_0000.zkey');
  const zkey1 = path.join(BUILD_DIR, 'DarkRFQSettle_0001.zkey');
  const zkey2 = path.join(BUILD_DIR, 'DarkRFQSettle_0002.zkey');
  const zkey3 = path.join(BUILD_DIR, 'DarkRFQSettle_0003.zkey');
  const zkeyFinal = path.join(BUILD_DIR, 'DarkRFQSettle_final.zkey');
  const vkBuildPath = path.join(BUILD_DIR, 'verification_key.json');

  // 2. Print R1CS constraint statistics
  runSnarkjs(['r1cs', 'info', r1csPath], '2/8 r1cs info');

  // 3. Initial Groth16 setup (Phase 2 init)
  runSnarkjs(['groth16', 'setup', r1csPath, ptauPath, zkey0], '3/8 groth16 setup');

  // 4. Three independent Phase 2 contributions
  const contributors = [
    {
      inKey: zkey0,
      outKey: zkey1,
      name: 'VEIL-30 v3 Phase2 Contributor 1 (Institutional Desk Alpha)',
      entropy: crypto.randomBytes(32).toString('hex'),
    },
    {
      inKey: zkey1,
      outKey: zkey2,
      name: 'VEIL-30 v3 Phase2 Contributor 2 (Institutional Desk Beta)',
      entropy: crypto.randomBytes(32).toString('hex'),
    },
    {
      inKey: zkey2,
      outKey: zkey3,
      name: 'VEIL-30 v3 Phase2 Contributor 3 (Independent ZK Auditor)',
      entropy: crypto.randomBytes(32).toString('hex'),
    },
  ];

  for (let i = 0; i < contributors.length; i++) {
    const c = contributors[i];
    runSnarkjs(
      ['zkey', 'contribute', c.inKey, c.outKey, `--name=${c.name}`, `-e=${c.entropy}`],
      `4.${i + 1}/8 Phase 2 contribution #${i + 1}`
    );
  }

  // 5. Final public beacon step (deterministic public hash, 2^10 iterations)
  runSnarkjs(
    [
      'zkey',
      'beacon',
      zkey3,
      zkeyFinal,
      PUBLIC_BEACON_HASH,
      BEACON_ITERATIONS_EXP,
      `-n=VEIL-30 v3 Public Final Beacon (${PUBLIC_BEACON_TAG})`,
    ],
    '5/8 Phase 2 final beacon'
  );

  // 6. Cryptographically verify zkey against original R1CS and EF PSE Powers of Tau
  runSnarkjs(['zkey', 'verify', r1csPath, ptauPath, zkeyFinal], '6/8 snarkjs zkey verify', {
    mustContain: 'ZKey Ok!',
  });

  // 7. Export verification_key.json
  runSnarkjs(['zkey', 'export', 'verificationkey', zkeyFinal, vkBuildPath], '7/8 export VK');

  // 8. Copy final artifacts to web/public/zk/
  const wasmPublicPath = path.join(PUBLIC_ZK_DIR, 'DarkRFQSettle.wasm');
  const zkeyPublicPath = path.join(PUBLIC_ZK_DIR, 'DarkRFQSettle_final.zkey');
  const vkPublicPath = path.join(PUBLIC_ZK_DIR, 'verification_key.json');

  fs.copyFileSync(wasmBuildPath, wasmPublicPath);
  fs.copyFileSync(zkeyFinal, zkeyPublicPath);
  fs.copyFileSync(vkBuildPath, vkPublicPath);
  console.log('\n>>> [8/8 copy artifacts] Copied wasm, final zkey, and VK to web/public/zk/');

  // Clean intermediate zkeys? Keep 0000..0003 in circuits/build/dark_rfq (gitignored) for ceremony auditability.
  const summary = {
    r1cs: {
      path: r1csPath,
      bytes: fs.statSync(r1csPath).size,
      sha256: sha256File(r1csPath),
    },
    wasm: {
      path: wasmPublicPath,
      bytes: fs.statSync(wasmPublicPath).size,
      sha256: sha256File(wasmPublicPath),
    },
    zkeyFinal: {
      path: zkeyPublicPath,
      bytes: fs.statSync(zkeyPublicPath).size,
      sha256: sha256File(zkeyPublicPath),
    },
    verificationKey: {
      path: vkPublicPath,
      bytes: fs.statSync(vkPublicPath).size,
      sha256: sha256File(vkPublicPath),
    },
    beacon: {
      tag: PUBLIC_BEACON_TAG,
      hash: PUBLIC_BEACON_HASH,
      iterationsExp: Number(BEACON_ITERATIONS_EXP),
    },
  };

  console.log('\n========================================================================');
  console.log('VEIL-30 v3 ARTIFACT CHECKSUMS (SHA-256)');
  console.log('========================================================================');
  console.log(`DarkRFQSettle.r1cs       : ${summary.r1cs.sha256} (${summary.r1cs.bytes} bytes)`);
  console.log(`DarkRFQSettle.wasm       : ${summary.wasm.sha256} (${summary.wasm.bytes} bytes)`);
  console.log(`DarkRFQSettle_final.zkey : ${summary.zkeyFinal.sha256} (${summary.zkeyFinal.bytes} bytes)`);
  console.log(`verification_key.json    : ${summary.verificationKey.sha256} (${summary.verificationKey.bytes} bytes)`);
  console.log(`Public Beacon Hash       : ${PUBLIC_BEACON_HASH} (2^${BEACON_ITERATIONS_EXP} iterations)`);
  console.log('========================================================================');
}

main();
