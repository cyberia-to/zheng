// ---
// tags: zheng, rust
// crystal-type: source
// crystal-domain: comp
// ---
//! The universal step CCS's layout: witness indices, constraint rows and
//! product slots (the tables in the module doc of `ccs::universal`).

/// Number of nox reduction patterns (tags 0..17).
pub const NUM_PATTERNS: usize = 18;
/// Poseidon2 rows per hash block: 60 round rows + the squeeze row (r14 = 60).
pub const NUM_ROUNDS: usize = hemera::ROUNDS_TOTAL + 1;
/// First partial round index (r14 = 5 transitions into hemera partial round 0).
pub const PARTIAL_FIRST: usize = hemera::ROUNDS_F / 2 - 1;
/// Number of partial rounds.
pub const NUM_PARTIAL: usize = hemera::ROUNDS_P;

/// Length of the universal witness before padding.
pub const Z_LEN: usize = IDX_Y + 1;
/// Rows of the universal instance (a power of two for the Spartan IOP).
pub const NUM_ROWS: usize = 128;
const _: () = assert!(ROW_PAT + PAT_ROWS <= NUM_ROWS);

/// z-index of register r at row t.
pub const fn reg_t(r: usize) -> usize {
    r
}
/// z-index of register r at row t+1.
pub const fn reg_t1(r: usize) -> usize {
    r + 16
}
/// z-index of the constant 1.
pub const CONST_IDX: usize = 32;
/// z-index of pattern selector s_p.
pub const fn sel(p: usize) -> usize {
    33 + p
}
/// z-index of round selector u_k.
pub const fn round_sel(k: usize) -> usize {
    51 + k
}
/// z-index of the partial-round flag π.
pub const IDX_PI: usize = 51 + NUM_ROUNDS;
/// z-index of the round-counter flag κ.
pub const IDX_KAPPA: usize = IDX_PI + 1;
/// z-index of the round constant rc.
pub const IDX_RC: usize = IDX_PI + 2;
/// z-index of state_k[8 + i] (capacity at row t).
pub const fn cap_k(i: usize) -> usize {
    IDX_PI + 3 + i
}
/// z-index of state_{k+1}[8 + i] (capacity at row t+1).
pub const fn cap_k1(i: usize) -> usize {
    IDX_PI + 11 + i
}
/// z-indices of the S-box witnesses `x²`, `x³`, `x⁴` and the S-box
/// output `y = x⁷` of `x = state_k[0] + rc`.
pub const IDX_Y2: usize = IDX_PI + 19;
pub const IDX_Y3: usize = IDX_Y2 + 1;
pub const IDX_Y4: usize = IDX_Y2 + 2;
pub const IDX_Y: usize = IDX_Y2 + 3;

/// z-index of Poseidon2 state_k[i]: rate in the trace registers
/// (r4-r7 = state[0..4], r10-r13 = state[4..8]), capacity in the aux columns.
pub const fn sk(i: usize) -> usize {
    match i {
        0..=3 => reg_t(4 + i),
        4..=7 => reg_t(10 + i - 4),
        _ => cap_k(i - 8),
    }
}
/// z-index of state_{k+1}[i].
pub const fn sk1(i: usize) -> usize {
    match i {
        0..=3 => reg_t1(4 + i),
        4..=7 => reg_t1(10 + i - 4),
        _ => cap_k1(i - 8),
    }
}

// ── rows ─────────────────────────────────────────────────────────────────────

pub(super) const ROW_SEL: usize = 0; // + p
pub(super) const ROW_SEL_SUM: usize = NUM_PATTERNS;
pub(super) const ROW_ROUND: usize = ROW_SEL_SUM + 1; // + k
pub(super) const ROW_ROUND_SUM: usize = ROW_ROUND + NUM_ROUNDS;
pub(super) const ROW_PI: usize = ROW_ROUND_SUM + 1;
pub(super) const ROW_KAPPA: usize = ROW_PI + 1;
pub(super) const ROW_RC: usize = ROW_PI + 2;
pub(super) const ROW_PAT: usize = ROW_PI + 3; // + i, i ∈ 0..PAT_ROWS
/// Pattern rows: the partial round's four S-box rows and 15 matmul rows
/// (lane 0, then lanes 2..16; lane 1 is the shared sum), plus one spare
/// row the partial round leaves empty.
pub(super) const PAT_ROWS: usize = 20;

// ── slots ────────────────────────────────────────────────────────────────────

pub(super) const A0: usize = 0;
pub(super) const B0: usize = 1;
pub(super) const C0: usize = 2;
pub(super) const D0: usize = 3;
pub(super) const E0: usize = 4;
pub(super) const A1: usize = 5;
pub(super) const B1: usize = 6;
pub(super) const C1: usize = 7;
pub(super) const D1: usize = 8;
pub(super) const E1: usize = 9;
pub(super) const F: usize = 10;
pub(super) const G: usize = 11;
pub(super) const H: usize = 12;
pub(super) const I: usize = 13;
pub(super) const P: usize = 14;
pub(super) const NUM_MATRICES: usize = 15;
/// The two degree-3 slot triples.
pub(super) const CDE0: (usize, usize, usize) = (C0, D0, E0);
pub(super) const CDE1: (usize, usize, usize) = (C1, D1, E1);
