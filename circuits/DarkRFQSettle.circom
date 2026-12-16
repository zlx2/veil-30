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

// Hiding salt commitment: H2(note_secret, note_nonce)
// Passed publicly to deposit_margin so note_secret is NEVER exposed on-chain during deposit.
template SaltCommitment() {
    signal input note_secret;
    signal input note_nonce;
    signal output out;

    component h = Hash2();
    h.left <== note_secret;
    h.right <== note_nonce;
    out <== h.out;
}

// 4-field shielded note commitment built strictly from Poseidon(2) binary tree:
// H2(H2(desk_id, quote_bal), H2(base_bal, salt_comm))
template NoteCommitment() {
    signal input desk_id;
    signal input quote_bal;
    signal input base_bal;
    signal input salt_comm;
    signal output out;

    component hLeft = Hash2();
    hLeft.left <== desk_id;
    hLeft.right <== quote_bal;

    component hRight = Hash2();
    hRight.left <== base_bal;
    hRight.right <== salt_comm;

    component hRoot = Hash2();
    hRoot.left <== hLeft.out;
    hRoot.right <== hRight.out;

    out <== hRoot.out;
}

// Unlinkable note-bound spending nullifier: H2(H2(desk_id, note_secret), note_commitment)
// Because note_secret is never revealed in deposit_margin, deposit -> settle linkability is broken.
template NoteNullifier() {
    signal input desk_id;
    signal input note_secret;
    signal input note_commitment;
    signal output out;

    component inner = Hash2();
    inner.left <== desk_id;
    inner.right <== note_secret;

    component outer = Hash2();
    outer.left <== inner.out;
    outer.right <== note_commitment;

    out <== outer.out;
}

// Epoch- and ownership-bound quote commitment:
//   quote_body_comm = Poseidon(6)(side, limit_price, size, body_salt, cancel_secret, epoch_id)
//   bound_quote_comm = H2(H2(desk_id, epoch_id), quote_body_comm)
// Matches on-chain commit_quote / cancel_quote binding and per-epoch Quote Merkle Tree leaves.
template BoundQuoteCommitment() {
    signal input desk_id;
    signal input side; // 0 = BUY, 1 = SELL
    signal input limit_price;
    signal input size;
    signal input body_salt;
    signal input cancel_secret;
    signal input epoch_id;
    signal output out;

    component body = Poseidon(6);
    body.inputs[0] <== side;
    body.inputs[1] <== limit_price;
    body.inputs[2] <== size;
    body.inputs[3] <== body_salt;
    body.inputs[4] <== cancel_secret;
    body.inputs[5] <== epoch_id;

    component tag = Hash2();
    tag.left <== desk_id;
    tag.right <== epoch_id;

    component bound = Hash2();
    bound.left <== tag.out;
    bound.right <== body.out;

    out <== bound.out;
}

// Binary Poseidon(2) Merkle inclusion verifier with strict boolean path index constraints.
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

// VEIL-30 Institutional Sealed-Bid RWA & Treasury Atomic Settlement Circuit (v3 Hardened)
// - True Deposit -> Settle Unlinkability via Hiding Salt Commitment: salt_comm = H2(note_secret, note_nonce)
// - Ownership- & Epoch-Bound Quotes: H2(H2(desk_id, epoch_id), Poseidon6(side, limit_price, size, body_salt, cancel_secret, epoch_id))
// - Exact Midpoint Execution: 2 * exec_price + mid_rem === buyer_limit_price + seller_limit_price (mid_rem in {0, 1})
// - Exact Full-Possible Fill (Anti-Dust): fill_size === min(buyer_size, seller_size)
// - Institutional Scale Trees: BAL_DEPTH=10 (1,024 notes), ASP_DEPTH=10 (1,024 desks), QUOTE_DEPTH=6 (64 quotes/epoch)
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
    signal input proof_min_price;
    signal input proof_max_price;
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
    signal input buyer_body_salt;
    signal input buyer_cancel_secret;
    signal input buyer_old_quote_bal;
    signal input buyer_old_base_bal;
    signal input buyer_old_note_secret;
    signal input buyer_old_note_nonce;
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
    signal input seller_body_salt;
    signal input seller_cancel_secret;
    signal input seller_old_quote_bal;
    signal input seller_old_base_bal;
    signal input seller_old_note_secret;
    signal input seller_old_note_nonce;
    signal input seller_bal_path[BAL_DEPTH];
    signal input seller_bal_indices[BAL_DEPTH];
    signal input seller_asp_path[ASP_DEPTH];
    signal input seller_asp_indices[ASP_DEPTH];
    signal input seller_quote_path[QUOTE_DEPTH];
    signal input seller_quote_indices[QUOTE_DEPTH];

    // Execution parameters
    signal input exec_price;
    signal input mid_rem;
    signal input fill_size;
    signal input notional;
    signal input notional_rem;

    // =========================================================================
    // 1. 64-BIT RANGE CONSTRAINTS & NON-ZERO SECRET/VALUE GUARDS
    // =========================================================================
    component rc_buyer_lp = Num2Bits(64);     rc_buyer_lp.in <== buyer_limit_price;
    component rc_seller_lp = Num2Bits(64);    rc_seller_lp.in <== seller_limit_price;
    component rc_exec_p = Num2Bits(64);       rc_exec_p.in <== exec_price;
    component rc_p_min = Num2Bits(64);        rc_p_min.in <== proof_min_price;
    component rc_p_max = Num2Bits(64);        rc_p_max.in <== proof_max_price;

    component rc_buyer_sz = Num2Bits(64);     rc_buyer_sz.in <== buyer_size;
    component rc_seller_sz = Num2Bits(64);    rc_seller_sz.in <== seller_size;
    component rc_fill_sz = Num2Bits(64);      rc_fill_sz.in <== fill_size;

    component rc_b_oq = Num2Bits(64);         rc_b_oq.in <== buyer_old_quote_bal;
    component rc_b_ob = Num2Bits(64);         rc_b_ob.in <== buyer_old_base_bal;
    component rc_s_oq = Num2Bits(64);         rc_s_oq.in <== seller_old_quote_bal;
    component rc_s_ob = Num2Bits(64);         rc_s_ob.in <== seller_old_base_bal;

    component rc_notional = Num2Bits(64);     rc_notional.in <== notional;
    component rc_rem = Num2Bits(64);          rc_rem.in <== notional_rem;

    // Non-zero fill_size and non-zero notional (prevent zero-value settlements)
    component fill_is_zero = IsZero();
    fill_is_zero.in <== fill_size;
    fill_is_zero.out === 0;

    component notional_is_zero = IsZero();
    notional_is_zero.in <== notional;
    notional_is_zero.out === 0;

    // Non-zero note secrets and cancel secrets
    component b_sec_zero = IsZero();
    b_sec_zero.in <== buyer_old_note_secret;
    b_sec_zero.out === 0;

    component s_sec_zero = IsZero();
    s_sec_zero.in <== seller_old_note_secret;
    s_sec_zero.out === 0;

    component b_csec_zero = IsZero();
    b_csec_zero.in <== buyer_cancel_secret;
    b_csec_zero.out === 0;

    component s_csec_zero = IsZero();
    s_csec_zero.in <== seller_cancel_secret;
    s_csec_zero.out === 0;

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
    // 2. EPOCH- & OWNERSHIP-BOUND SEALED QUOTE INCLUSION & NULLIFIERS
    // =========================================================================
    component b_qcomm = BoundQuoteCommitment();
    b_qcomm.desk_id <== buyer_desk_id;
    b_qcomm.side <== 0; // BUY
    b_qcomm.limit_price <== buyer_limit_price;
    b_qcomm.size <== buyer_size;
    b_qcomm.body_salt <== buyer_body_salt;
    b_qcomm.cancel_secret <== buyer_cancel_secret;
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
    b_qnull.right <== buyer_cancel_secret;
    b_qnull.out === buyer_quote_nullifier;

    component s_qcomm = BoundQuoteCommitment();
    s_qcomm.desk_id <== seller_desk_id;
    s_qcomm.side <== 1; // SELL
    s_qcomm.limit_price <== seller_limit_price;
    s_qcomm.size <== seller_size;
    s_qcomm.body_salt <== seller_body_salt;
    s_qcomm.cancel_secret <== seller_cancel_secret;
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
    s_qnull.right <== seller_cancel_secret;
    s_qnull.out === seller_quote_nullifier;

    // =========================================================================
    // 3. INSTITUTIONAL COMPLIANCE WHITELIST (LOAD-BEARING DEPTH-10 ASP PROOFS)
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
    // 4. UNLINKABLE SHIELDED MARGIN EXISTENCE & SOLVENCY PROOFS (DEPTH-10)
    // =========================================================================
    component b_old_scomm = SaltCommitment();
    b_old_scomm.note_secret <== buyer_old_note_secret;
    b_old_scomm.note_nonce <== buyer_old_note_nonce;

    component b_old_note = NoteCommitment();
    b_old_note.desk_id <== buyer_desk_id;
    b_old_note.quote_bal <== buyer_old_quote_bal;
    b_old_note.base_bal <== buyer_old_base_bal;
    b_old_note.salt_comm <== b_old_scomm.out;

    component b_bal_proof = MerkleProof(BAL_DEPTH);
    b_bal_proof.leaf <== b_old_note.out;
    for (var i = 0; i < BAL_DEPTH; i++) {
        b_bal_proof.path_elements[i] <== buyer_bal_path[i];
        b_bal_proof.path_indices[i] <== buyer_bal_indices[i];
    }
    b_bal_proof.root === old_bal_root;

    component s_old_scomm = SaltCommitment();
    s_old_scomm.note_secret <== seller_old_note_secret;
    s_old_scomm.note_nonce <== seller_old_note_nonce;

    component s_old_note = NoteCommitment();
    s_old_note.desk_id <== seller_desk_id;
    s_old_note.quote_bal <== seller_old_quote_bal;
    s_old_note.base_bal <== seller_old_base_bal;
    s_old_note.salt_comm <== s_old_scomm.out;

    component s_bal_proof = MerkleProof(BAL_DEPTH);
    s_bal_proof.leaf <== s_old_note.out;
    for (var i = 0; i < BAL_DEPTH; i++) {
        s_bal_proof.path_elements[i] <== seller_bal_path[i];
        s_bal_proof.path_indices[i] <== seller_bal_indices[i];
    }
    s_bal_proof.root === old_bal_root;

    // Exact full-possible fill (kills 1-stroop dust-fill & over-fill manipulation):
    // fill_size === min(buyer_size, seller_size)
    component leFill = LessEqThan(64);
    leFill.in[0] <== buyer_size;
    leFill.in[1] <== seller_size;
    signal buyer_smaller <== leFill.out;
    fill_size === seller_size + buyer_smaller * (buyer_size - seller_size);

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
    // 5. EXACT MIDPOINT EXECUTION & LIVE REDSTONE ORACLE PRICE COLLAR
    // =========================================================================
    // Enforce crossed book: seller_limit_price <= buyer_limit_price
    component slp_le_blp = LessEqThan(64);
    slp_le_blp.in[0] <== seller_limit_price;
    slp_le_blp.in[1] <== buyer_limit_price;
    slp_le_blp.out === 1;

    // Enforce exact midpoint: 2 * exec_price + mid_rem === buyer_limit_price + seller_limit_price
    mid_rem * (mid_rem - 1) === 0;
    2 * exec_price + mid_rem === buyer_limit_price + seller_limit_price;

    // Explicit limit and collar containment: proof_min_price <= exec_price <= proof_max_price
    component pmin_le_exec = LessEqThan(64);
    pmin_le_exec.in[0] <== proof_min_price;
    pmin_le_exec.in[1] <== exec_price;
    pmin_le_exec.out === 1;

    component exec_le_pmax = LessEqThan(64);
    exec_le_pmax.in[0] <== exec_price;
    exec_le_pmax.in[1] <== proof_max_price;
    exec_le_pmax.out === 1;

    // =========================================================================
    // 6. VALUE CONSERVATION, UNLINKABLE NULLIFIERS & DETERMINISTIC NEW SECRETS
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
    b_null.note_secret <== buyer_old_note_secret;
    b_null.note_commitment <== b_old_note.out;
    b_null.out === buyer_nullifier;

    component s_null = NoteNullifier();
    s_null.desk_id <== seller_desk_id;
    s_null.note_secret <== seller_old_note_secret;
    s_null.note_commitment <== s_old_note.out;
    s_null.out === seller_nullifier;

    // Deterministic post-trade note secret & salt commitment (nonce = 1):
    // Both desks recover their own post-trade secret from (old_note_secret, body_salt);
    // a matchmaker can never invent an unknown salt to lock institutional funds.
    component b_new_secret = Hash2();
    b_new_secret.left <== buyer_old_note_secret;
    b_new_secret.right <== buyer_body_salt;

    component b_new_scomm = SaltCommitment();
    b_new_scomm.note_secret <== b_new_secret.out;
    b_new_scomm.note_nonce <== 1;

    component s_new_secret = Hash2();
    s_new_secret.left <== seller_old_note_secret;
    s_new_secret.right <== seller_body_salt;

    component s_new_scomm = SaltCommitment();
    s_new_scomm.note_secret <== s_new_secret.out;
    s_new_scomm.note_nonce <== 1;

    component b_new_note = NoteCommitment();
    b_new_note.desk_id <== buyer_desk_id;
    b_new_note.quote_bal <== buyer_new_quote_bal;
    b_new_note.base_bal <== buyer_new_base_bal;
    b_new_note.salt_comm <== b_new_scomm.out;
    b_new_note.out === new_buyer_note;

    component s_new_note = NoteCommitment();
    s_new_note.desk_id <== seller_desk_id;
    s_new_note.quote_bal <== seller_new_quote_bal;
    s_new_note.base_bal <== seller_new_base_bal;
    s_new_note.salt_comm <== s_new_scomm.out;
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
        proof_min_price,
        proof_max_price,
        buyer_nullifier,
        seller_nullifier,
        new_buyer_note,
        new_seller_note
    ]
} = DarkRFQSettle(10, 10, 6, 10000000);
