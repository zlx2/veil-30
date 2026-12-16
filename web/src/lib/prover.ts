import type { Groth16ProofJson, Groth16VkJson } from 'snarkjs';

let cachedVk: Groth16VkJson | null = null;
let snarkjsPromise: Promise<typeof import('snarkjs')> | null = null;
let artifactsWarmed = false;

/** Lazily loads snarkjs in the background without blocking Step 1 network waves. */
export function preloadProver(): Promise<typeof import('snarkjs')> {
  if (!snarkjsPromise) {
    snarkjsPromise = import('snarkjs');
  }
  return snarkjsPromise;
}

/** Warms browser HTTP cache for circuit WASM & zkey in background during Steps 1-2. */
export function warmCircuitArtifacts(): void {
  if (artifactsWarmed) return;
  artifactsWarmed = true;
  void preloadProver().catch(() => {});
  void loadVerificationKey().catch(() => {});
  void fetch('./zk/DarkRFQSettle.wasm').catch(() => {});
  void fetch('./zk/DarkRFQSettle_final.zkey').catch(() => {});
}

export async function loadVerificationKey(): Promise<Groth16VkJson> {
  if (cachedVk) return cachedVk;
  const res = await fetch('./zk/verification_key.json');
  if (!res.ok) throw new Error(`Failed to fetch verification_key.json (${res.status})`);
  cachedVk = (await res.json()) as Groth16VkJson;
  return cachedVk;
}

export async function generateSettlementProof(
  circuitInput: Record<string, string | string[]>
): Promise<{
  proof: Groth16ProofJson;
  publicSignals: string[];
  proveMs: number;
  verifiedOffchain: boolean;
}> {
  const snarkjs = await preloadProver();
  const t0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    circuitInput,
    './zk/DarkRFQSettle.wasm',
    './zk/DarkRFQSettle_final.zkey'
  );
  const proveMs = Math.round(performance.now() - t0);
  const vk = await loadVerificationKey();
  const verifiedOffchain = await snarkjs.groth16.verify(vk, publicSignals, proof);
  return { proof, publicSignals, proveMs, verifiedOffchain };
}
