import type { Groth16ProofJson, Groth16VkJson } from 'snarkjs';

let cachedVk: Groth16VkJson | null = null;
let snarkjsPromise: Promise<typeof import('snarkjs')> | null = null;

/** Lazily loads snarkjs so initial page paint stays lightweight while warming in parallel during Step 1. */
export function preloadProver(): Promise<typeof import('snarkjs')> {
  if (!snarkjsPromise) {
    snarkjsPromise = import('snarkjs');
  }
  return snarkjsPromise;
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
