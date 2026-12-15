declare module 'snarkjs' {
  export interface Groth16ProofJson {
    pi_a: [string, string, string];
    pi_b: [[string, string], [string, string], [string, string]];
    pi_c: [string, string, string];
    protocol: string;
    curve: string;
  }

  export interface Groth16VkJson {
    protocol: string;
    curve: string;
    nPublic: number;
    vk_alpha_1: [string, string, string];
    vk_beta_2: [[string, string], [string, string], [string, string]];
    vk_gamma_2: [[string, string], [string, string], [string, string]];
    vk_delta_2: [[string, string], [string, string], [string, string]];
    vk_alphabeta_12: unknown;
    IC: [string, string, string][];
  }

  export const groth16: {
    fullProve(
      input: Record<string, string | string[]>,
      wasmFile: string | Uint8Array,
      zkeyFile: string | Uint8Array
    ): Promise<{ proof: Groth16ProofJson; publicSignals: string[] }>;
    verify(
      vkey: Groth16VkJson,
      publicSignals: string[],
      proof: Groth16ProofJson
    ): Promise<boolean>;
  };
}

declare module 'circomlibjs' {
  export interface PoseidonFn {
    (inputs: (bigint | number | string)[]): Uint8Array;
    F: {
      toObject(x: Uint8Array): bigint;
    };
  }
  export function buildPoseidon(): Promise<PoseidonFn>;
}
