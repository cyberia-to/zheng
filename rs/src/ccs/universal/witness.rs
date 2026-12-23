// ---
// tags: zheng, rust
// crystal-type: source
// crystal-domain: comp
// ---
//! The universal step CCS's witness: one trace pair, or one synthetic
//! Poseidon2 transition, laid out as `ccs::universal::layout` indexes it.

use nebu::Goldilocks;

use super::layout::*;
use super::partial_rc;
use crate::types::CCSWitness;

/// Poseidon2 capacity columns of one witness: state_k[8..16], state_{k+1}[8..16].
#[derive(Clone, Copy, Debug, Default)]
pub struct Capacity {
    pub k: [Goldilocks; 8],
    pub k1: [Goldilocks; 8],
}

/// Build the universal witness for the pair (row t, row t+1).
///
/// Selectors, round selectors, flags, the round constant and the S-box
/// witnesses are all derived from the registers — the prover supplies only
/// the capacity columns (`caps`, needed on hash rows). A tag outside 0..18
/// or a round index outside 0..61 leaves the one-hot rows unsatisfiable;
/// the commit-time gate reports such rows.
pub fn universal_witness(
    regs_t: &[Goldilocks; 16],
    regs_t1: &[Goldilocks; 16],
    caps: Option<&Capacity>,
) -> CCSWitness {
    let mut z = vec![Goldilocks::ZERO; Z_LEN];
    z[..16].copy_from_slice(regs_t);
    z[16..32].copy_from_slice(regs_t1);
    z[CONST_IDX] = Goldilocks::ONE;

    let tag = regs_t[0].canonicalize().as_u64();
    if (tag as usize) < NUM_PATTERNS {
        z[sel(tag as usize)] = Goldilocks::ONE;
    }
    if tag == 15 {
        let k = regs_t[14].canonicalize().as_u64() as usize;
        if k < NUM_ROUNDS {
            z[round_sel(k)] = Goldilocks::ONE;
        }
        if k < NUM_ROUNDS - 1 {
            z[IDX_KAPPA] = Goldilocks::ONE;
        }
        if let Some(c) = caps {
            z[cap_k(0)..cap_k(8)].copy_from_slice(&c.k);
            z[cap_k1(0)..cap_k1(8)].copy_from_slice(&c.k1);
        }
        if (PARTIAL_FIRST..PARTIAL_FIRST + NUM_PARTIAL).contains(&k) {
            let rc = partial_rc(k - PARTIAL_FIRST);
            z[IDX_PI] = Goldilocks::ONE;
            z[IDX_RC] = rc;
            let x = regs_t[4] + rc;
            z[IDX_Y2] = x * x;
            z[IDX_Y3] = z[IDX_Y2] * x;
            z[IDX_Y4] = z[IDX_Y2] * z[IDX_Y2];
            z[IDX_Y] = z[IDX_Y4] * z[IDX_Y3];
        }
    }
    CCSWitness { z }
}

/// Test witness from z-index assignments: `vals` are (z-index, value) pairs
/// over the register columns (`reg_t`, `reg_t1`); selectors and flags are
/// derived from r0/r14 exactly as for a real trace pair.
#[cfg(test)]
pub(crate) fn test_witness(vals: &[(usize, u64)]) -> CCSWitness {
    let mut regs = [[Goldilocks::ZERO; 16]; 2];
    for &(idx, v) in vals {
        regs[idx / 16][idx % 16] = Goldilocks::new(v);
    }
    universal_witness(&regs[0], &regs[1], None)
}

/// Registers of a synthetic Poseidon2 round row: the post-round state `k`
/// laid out as nox lays out a hash row (r0 = 15, rate in r4-r7 / r10-r13,
/// r14 = k), everything else zero.
pub fn poseidon_regs(state: &[Goldilocks; 16], k: usize) -> [Goldilocks; 16] {
    let mut r = [Goldilocks::ZERO; 16];
    r[0] = Goldilocks::new(15);
    r[4..8].copy_from_slice(&state[0..4]);
    r[10..14].copy_from_slice(&state[4..8]);
    r[14] = Goldilocks::new(k as u64);
    r
}

/// Capacity columns from two full 16-element states.
pub fn capacity(state_k: &[Goldilocks; 16], state_k1: &[Goldilocks; 16]) -> Capacity {
    let mut c = Capacity::default();
    c.k.copy_from_slice(&state_k[8..16]);
    c.k1.copy_from_slice(&state_k1[8..16]);
    c
}

/// The universal witness of one synthetic Poseidon2 transition
/// state_k → state_{k+1} (round index k, 0..60) — the row shape shared by
/// the Fiat-Shamir transcript replay and the BBG root chain.
pub fn poseidon_witness(
    state_k: &[Goldilocks; 16],
    state_k1: &[Goldilocks; 16],
    k: usize,
) -> CCSWitness {
    let caps = capacity(state_k, state_k1);
    universal_witness(
        &poseidon_regs(state_k, k),
        &poseidon_regs(state_k1, k + 1),
        Some(&caps),
    )
}
