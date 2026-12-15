pragma circom 2.1.6;

// Minimal Gate 2 BN254 Groth16 circuit: proves knowledge of secret factors a, b such that a * b === c
template ProbeMul() {
    signal input a;
    signal input b;
    signal output c;

    c <== a * b;
}

component main = ProbeMul();
