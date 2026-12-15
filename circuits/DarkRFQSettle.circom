pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

// 2-to-1 Poseidon(2) wrapper matching Soroban CAP-75 poseidon_permutation (BN254, t=3, d=5, Rf=8, Rp=57)
template Hash2() {
    signal input left;
    signal input right;
    signal output out;

    component p = Poseidon(2);
    p.inputs[0] <== left;
    p.inputs[1] <== right;
    out <== p.out;
}

// 4-field shielded note commitment built strictly from Poseidon(2) binary tree
template NoteCommitment() {
    signal input desk_id;
    signal input quote_bal;
    signal input base_bal;
    signal input note_salt;
    signal output out;

    component hLeft = Hash2();
    hLeft.left <== desk_id;
    hLeft.right <== quote_bal;

    component hRight = Hash2();
    hRight.left <== base_bal;
    hRight.right <== note_salt;

    component hRoot = Hash2();
    hRoot.left <== hLeft.out;
    hRoot.right <== hRight.out;

    out <== hRoot.out;
}

// Note-bound nullifier: H2(H2(desk_id, note_salt), note_commitment)
// Binding note_commitment eliminates cross-note nullifier collisions even under repeated salts.
template NoteNullifier() {
    signal input desk_id;
    signal input note_salt;
    signal input note_commitment;
    signal output out;

    component inner = Hash2();
    inner.left <== desk_id;
    inner.right <== note_salt;

    component outer = Hash2();
    outer.left <== inner.out;
    outer.right <== note_commitment;

    out <== outer.out;
}

// Bound quote commitment = Poseidon2(desk_id, Poseidon5(side, limit_price, size, quote_salt, epoch_id))
// Computed on-chain during commit_quote and inserted into the on-chain Quote Merkle Tree.
template BoundQuoteCommitment() {
    signal input desk_id;
    signal input side; // 0 = BUY, 1 = SELL
    signal input limit_price;
    signal input size;
    signal input quote_salt;
    signal input epoch_id;
    signal output out;

    component body = Poseidon(5);
    body.inputs[0] <== side;
    body.inputs[1] <== limit_price;
    body.inputs[2] <== size;
    body.inputs[3] <== quote_salt;
    body.inputs[4] <== epoch_id;

    component bound = Hash2();
    bound.left <== desk_id;
    bound.right <== body.out;

    out <== bound.out;
}

// Binary Poseidon(2) Merkle inclusion verifier.
template MerkleProof(DEPTH) {
    signal input leaf;
    signal input path_elements[DEPTH];
    signal input path_indices[DEPTH];
    signal output root;

    signal cur[DEPTH + 1];
    cur[0] <== leaf;

    component hashers[DEPTH];
    signal left[DEPTH];
    signal right[DEPTH];

    for (var i = 0; i < DEPTH; i++) {
        // Enforce path_indices[i] is strictly boolean (0 or 1)
        path_indices[i] * (path_indices[i] - 1) === 0;

        left[i] <== cur[i] + path_indices[i] * (path_elements[i] - cur[i]);
        right[i] <== path_elements[i] + path_indices[i] * (cur[i] - path_elements[i]);

        hashers[i] = Hash2();
        hashers[i].left <== left[i];
        hashers[i].right <== right[i];
        cur[i + 1] <== hashers[i].out;
    }

    root <== cur[DEPTH];
}

// VEIL-30 Institutional Sealed-Bid RWA & Treasury Atomic Settlement Circuit (v2 Hardened)
// - Unlinkable Quote Merkle Tree (QUOTE_DEPTH=4): hides WHICH desks matched and trade direction on-chain!
// - Deterministic Post-Trade Salt: new_note_salt = H2(old_note_salt, quote_salt) prevents fund-bricking!
// - Note-Bound Nullifiers: H2(H2(desk_id, note_salt), note_commitment) prevents cross-note collisions!
// BAL_DEPTH = 8 (256 notes), ASP_DEPTH = 4 (16 desks/clearinghouse), QUOTE_DEPTH = 4 (16 quotes/clearinghouse)
template DarkRFQSettle(BAL_DEPTH, ASP_DEPTH, QUOTE_DEPTH, PRICE_SCALE) {
    // =========================================================================
    // PUBLIC INPUTS (12 BN254 Fr elements bound on-chain by Veil30Clearinghouse)
    // =========================================================================
    signal input old_bal_root;
    signal input asp_root;
    signal input quote_root;
    signal input epoch_id;
    signal input buyer_quote_nullifier;
    signal input seller_quote_nullifier;
    signal input oracle_min_price;
    signal input oracle_max_price;
    signal input buyer_nullifier;
    signal input seller_nullifier;
    signal input new_buyer_note;
    signal input new_seller_note;

    // =========================================================================
    // PRIVATE WITNESSES (never leave the prover / browser)
    // =========================================================================
    // Buyer (Desk A)
    signal input buyer_desk_id;
    signal input buyer_pk_hash;
    signal input buyer_limit_price;
    signal input buyer_size;
    signal input buyer_quote_salt;
    signal input buyer_old_quote_bal;
    signal input buyer_old_base_bal;
    signal input buyer_old_note_salt;
    signal input buyer_bal_path[BAL_DEPTH];
    signal input buyer_bal_indices[BAL_DEPTH];
    signal input buyer_asp_path[ASP_DEPTH];
    signal input buyer_asp_indices[ASP_DEPTH];
    signal input buyer_quote_path[QUOTE_DEPTH];
    signal input buyer_quote_indices[QUOTE_DEPTH];

    // Seller (Desk B)
    signal input seller_desk_id;
    signal input seller_pk_hash;
    signal input seller_limit_price;
    signal input seller_size;
    signal input seller_quote_salt;
    signal input seller_old_quote_bal;
    signal input seller_old_base_bal;
    signal input seller_old_note_salt;
    signal input seller_bal_path[BAL_DEPTH];
    signal input seller_bal_indices[BAL_DEPTH];
    signal input seller_asp_path[ASP_DEPTH];
    signal input seller_asp_indices[ASP_DEPTH];
    signal input seller_quote_path[QUOTE_DEPTH];
    signal input seller_quote_indices[QUOTE_DEPTH];

    // Execution parameters
    signal input exec_price;
    signal input fill_size;
    signal input notional;
    signal input notional_rem;

    // =========================================================================
    // 1. 64-BIT RANGE CONSTRAINTS (ANTI FIELD WRAP-AROUND / OVERFLOW)
    // =========================================================================
    component rc_buyer_lp = Num2Bits(64);     rc_buyer_lp.in <== buyer_limit_price;
    component rc_seller_lp = Num2Bits(64);    rc_seller_lp.in <== seller_limit_price;
    component rc_exec_p = Num2Bits(64);       rc_exec_p.in <== exec_price;
    component rc_ora_min = Num2Bits(64);      rc_ora_min.in <== oracle_min_price;
    component rc_ora_max = Num2Bits(64);      rc_ora_max.in <== oracle_max_price;

    component rc_buyer_sz = Num2Bits(64);     rc_buyer_sz.in <== buyer_size;
    component rc_seller_sz = Num2Bits(64);    rc_seller_sz.in <== seller_size;
    component rc_fill_sz = Num2Bits(64);      rc_fill_sz.in <== fill_size;

    component rc_b_oq = Num2Bits(64);         rc_b_oq.in <== buyer_old_quote_bal;
    component rc_b_ob = Num2Bits(64);         rc_b_ob.in <== buyer_old_base_bal;
    component rc_s_oq = Num2Bits(64);         rc_s_oq.in <== seller_old_quote_bal;
    component rc_s_ob = Num2Bits(64);         rc_s_ob.in <== seller_old_base_bal;

    component rc_notional = Num2Bits(64);     rc_notional.in <== notional;
    component rc_rem = Num2Bits(64);          rc_rem.in <== notional_rem;

    // Non-zero fill_size and non-zero notional (prevent zero-value dust settlements)
    component fill_is_zero = IsZero();
    fill_is_zero.in <== fill_size;
    fill_is_zero.out === 0;

    component notional_is_zero = IsZero();
    notional_is_zero.in <== notional;
    notional_is_zero.out === 0;

    // Prevent wash trading / self-settlement (buyer_desk_id !== seller_desk_id)
    component same_desk = IsEqual();
    same_desk.in[0] <== buyer_desk_id;
    same_desk.in[1] <== seller_desk_id;
    same_desk.out === 0;

    // Prevent identical balance or quote nullifiers
    component same_null = IsEqual();
    same_null.in[0] <== buyer_nullifier;
    same_null.in[1] <== seller_nullifier;
    same_null.out === 0;

    component same_qnull = IsEqual();
    same_qnull.in[0] <== buyer_quote_nullifier;
    same_qnull.in[1] <== seller_quote_nullifier;
    same_qnull.out === 0;

    // Exact fixed-point notional check:
    // fill_size * exec_price === notional * PRICE_SCALE + notional_rem (0 <= notional_rem < PRICE_SCALE)
    fill_size * exec_price === notional * PRICE_SCALE + notional_rem;

    component rem_lt_scale = LessThan(64);
    rem_lt_scale.in[0] <== notional_rem;
    rem_lt_scale.in[1] <== PRICE_SCALE;
    rem_lt_scale.out === 1;

    // =========================================================================
    // 2. UNLINKABLE SEALED QUOTE INCLUSION & QUOTE NULLIFIERS (HIDES COUNTERPARTIES!)
    // =========================================================================
    component b_qcomm = BoundQuoteCommitment();
    b_qcomm.desk_id <== buyer_desk_id;
    b_qcomm.side <== 0; // BUY
    b_qcomm.limit_price <== buyer_limit_price;
    b_qcomm.size <== buyer_size;
    b_qcomm.quote_salt <== buyer_quote_salt;
    b_qcomm.epoch_id <== epoch_id;

    component b_qproof = MerkleProof(QUOTE_DEPTH);
    b_qproof.leaf <== b_qcomm.out;
    for (var i = 0; i < QUOTE_DEPTH; i++) {
        b_qproof.path_elements[i] <== buyer_quote_path[i];
        b_qproof.path_indices[i] <== buyer_quote_indices[i];
    }
    b_qproof.root === quote_root;

    component b_qnull = Hash2();
    b_qnull.left <== b_qcomm.out;
    b_qnull.right <== buyer_quote_salt;
    b_qnull.out === buyer_quote_nullifier;

    component s_qcomm = BoundQuoteCommitment();
    s_qcomm.desk_id <== seller_desk_id;
    s_qcomm.side <== 1; // SELL
    s_qcomm.limit_price <== seller_limit_price;
    s_qcomm.size <== seller_size;
    s_qcomm.quote_salt <== seller_quote_salt;
    s_qcomm.epoch_id <== epoch_id;

    component s_qproof = MerkleProof(QUOTE_DEPTH);
    s_qproof.leaf <== s_qcomm.out;
    for (var i = 0; i < QUOTE_DEPTH; i++) {
        s_qproof.path_elements[i] <== seller_quote_path[i];
        s_qproof.path_indices[i] <== seller_quote_indices[i];
    }
    s_qproof.root === quote_root;

    component s_qnull = Hash2();
    s_qnull.left <== s_qcomm.out;
    s_qnull.right <== seller_quote_salt;
    s_qnull.out === seller_quote_nullifier;

    // =========================================================================
    // 3. INSTITUTIONAL COMPLIANCE WHITELIST (LOAD-BEARING ASP MEMBERSHIP PROOFS)
    // =========================================================================
    component b_asp_leaf = Hash2();
    b_asp_leaf.left <== buyer_desk_id;
    b_asp_leaf.right <== buyer_pk_hash;

    component b_asp_proof = MerkleProof(ASP_DEPTH);
    b_asp_proof.leaf <== b_asp_leaf.out;
    for (var i = 0; i < ASP_DEPTH; i++) {
        b_asp_proof.path_elements[i] <== buyer_asp_path[i];
        b_asp_proof.path_indices[i] <== buyer_asp_indices[i];
    }
    b_asp_proof.root === asp_root;

    component s_asp_leaf = Hash2();
    s_asp_leaf.left <== seller_desk_id;
    s_asp_leaf.right <== seller_pk_hash;

    component s_asp_proof = MerkleProof(ASP_DEPTH);
    s_asp_proof.leaf <== s_asp_leaf.out;
    for (var i = 0; i < ASP_DEPTH; i++) {
        s_asp_proof.path_elements[i] <== seller_asp_path[i];
        s_asp_proof.path_indices[i] <== seller_asp_indices[i];
    }
    s_asp_proof.root === asp_root;

    // =========================================================================
    // 4. SHIELDED MARGIN EXISTENCE & SOLVENCY PROOFS
    // =========================================================================
    component b_old_note = NoteCommitment();
    b_old_note.desk_id <== buyer_desk_id;
    b_old_note.quote_bal <== buyer_old_quote_bal;
    b_old_note.base_bal <== buyer_old_base_bal;
    b_old_note.note_salt <== buyer_old_note_salt;

    component b_bal_proof = MerkleProof(BAL_DEPTH);
    b_bal_proof.leaf <== b_old_note.out;
    for (var i = 0; i < BAL_DEPTH; i++) {
        b_bal_proof.path_elements[i] <== buyer_bal_path[i];
        b_bal_proof.path_indices[i] <== buyer_bal_indices[i];
    }
    b_bal_proof.root === old_bal_root;

    component s_old_note = NoteCommitment();
    s_old_note.desk_id <== seller_desk_id;
    s_old_note.quote_bal <== seller_old_quote_bal;
    s_old_note.base_bal <== seller_old_base_bal;
    s_old_note.note_salt <== seller_old_note_salt;

    component s_bal_proof = MerkleProof(BAL_DEPTH);
    s_bal_proof.leaf <== s_old_note.out;
    for (var i = 0; i < BAL_DEPTH; i++) {
        s_bal_proof.path_elements[i] <== seller_bal_path[i];
        s_bal_proof.path_indices[i] <== seller_bal_indices[i];
    }
    s_bal_proof.root === old_bal_root;

    // Fill size respects both desks' sealed size caps
    component fill_le_bsz = LessEqThan(64);
    fill_le_bsz.in[0] <== fill_size;
    fill_le_bsz.in[1] <== buyer_size;
    fill_le_bsz.out === 1;

    component fill_le_ssz = LessEqThan(64);
    fill_le_ssz.in[0] <== fill_size;
    fill_le_ssz.in[1] <== seller_size;
    fill_le_ssz.out === 1;

    // Margin solvency
    component not_le_bq = LessEqThan(64);
    not_le_bq.in[0] <== notional;
    not_le_bq.in[1] <== buyer_old_quote_bal;
    not_le_bq.out === 1;

    component fill_le_sb = LessEqThan(64);
    fill_le_sb.in[0] <== fill_size;
    fill_le_sb.in[1] <== seller_old_base_bal;
    fill_le_sb.out === 1;

    // =========================================================================
    // 5. FAIR MATCHING & LIVE REDSTONE ORACLE PRICE COLLAR
    // =========================================================================
    component exec_le_blp = LessEqThan(64);
    exec_le_blp.in[0] <== exec_price;
    exec_le_blp.in[1] <== buyer_limit_price;
    exec_le_blp.out === 1;

    component slp_le_exec = LessEqThan(64);
    slp_le_exec.in[0] <== seller_limit_price;
    slp_le_exec.in[1] <== exec_price;
    slp_le_exec.out === 1;

    component omin_le_exec = LessEqThan(64);
    omin_le_exec.in[0] <== oracle_min_price;
    omin_le_exec.in[1] <== exec_price;
    omin_le_exec.out === 1;

    component exec_le_omax = LessEqThan(64);
    exec_le_omax.in[0] <== exec_price;
    exec_le_omax.in[1] <== oracle_max_price;
    exec_le_omax.out === 1;

    // =========================================================================
    // 6. VALUE CONSERVATION, NOTE-BOUND NULLIFIERS & DETERMINISTIC NEW SALTS
    // =========================================================================
    signal buyer_new_quote_bal <== buyer_old_quote_bal - notional;
    signal buyer_new_base_bal <== buyer_old_base_bal + fill_size;
    signal seller_new_quote_bal <== seller_old_quote_bal + notional;
    signal seller_new_base_bal <== seller_old_base_bal - fill_size;

    component rc_b_nq = Num2Bits(64); rc_b_nq.in <== buyer_new_quote_bal;
    component rc_b_nb = Num2Bits(64); rc_b_nb.in <== buyer_new_base_bal;
    component rc_s_nq = Num2Bits(64); rc_s_nq.in <== seller_new_quote_bal;
    component rc_s_nb = Num2Bits(64); rc_s_nb.in <== seller_new_base_bal;

    component b_null = NoteNullifier();
    b_null.desk_id <== buyer_desk_id;
    b_null.note_salt <== buyer_old_note_salt;
    b_null.note_commitment <== b_old_note.out;
    b_null.out === buyer_nullifier;

    component s_null = NoteNullifier();
    s_null.desk_id <== seller_desk_id;
    s_null.note_salt <== seller_old_note_salt;
    s_null.note_commitment <== s_old_note.out;
    s_null.out === seller_nullifier;

    // Deterministic new_note_salt = H2(old_note_salt, quote_salt):
    // Both desks can always recover their own post-trade salt from their own secrets;
    // a buggy or malicious matchmaker cannot pick a colliding or unknown salt to lock funds!
    component b_new_salt = Hash2();
    b_new_salt.left <== buyer_old_note_salt;
    b_new_salt.right <== buyer_quote_salt;

    component s_new_salt = Hash2();
    s_new_salt.left <== seller_old_note_salt;
    s_new_salt.right <== seller_quote_salt;

    component b_new_note = NoteCommitment();
    b_new_note.desk_id <== buyer_desk_id;
    b_new_note.quote_bal <== buyer_new_quote_bal;
    b_new_note.base_bal <== buyer_new_base_bal;
    b_new_note.note_salt <== b_new_salt.out;
    b_new_note.out === new_buyer_note;

    component s_new_note = NoteCommitment();
    s_new_note.desk_id <== seller_desk_id;
    s_new_note.quote_bal <== seller_new_quote_bal;
    s_new_note.base_bal <== seller_new_base_bal;
    s_new_note.note_salt <== s_new_salt.out;
    s_new_note.out === new_seller_note;
}

component main {
    public [
        old_bal_root,
        asp_root,
        quote_root,
        epoch_id,
        buyer_quote_nullifier,
        seller_quote_nullifier,
        oracle_min_price,
        oracle_max_price,
        buyer_nullifier,
        seller_nullifier,
        new_buyer_note,
        new_seller_note
    ]
} = DarkRFQSettle(8, 4, 4, 10000000);
