// ---
// tags: zheng, rust
// crystal-type: source
// crystal-domain: comp
// ---
//! CCS witness construction from nox execution traces.
//!
//! Every Layer-1 row — a trace pair (t, t+1), a replayed Fiat-Shamir
//! Poseidon2 round, a BBG root-chain compression — is a witness of the ONE
//! universal step instance (`universal.rs`). The opening bindings (axis,
//! hash, look) are degree-1 eq steps over a second, tiny instance
//! (`verifier_steps::eq_instance`). Two instances, two accumulators, for
//! any program.

pub mod hash_binding;
pub mod particle;
pub mod root;
pub mod selector;
pub mod transcript;
pub mod universal;
pub mod verifier_steps;

pub use hash_binding::build_hash_binding_steps_from_trace;
pub use particle::{HashAux, replay_states};
pub use root::{RootLeaves, build_root_steps, compress4, root_from_leaves, root_to_bytes};
pub use selector::constraint_eval;
pub use transcript::build_transcript_steps;
pub use universal::{
    CONST_IDX, Capacity, NUM_ROWS, Z_LEN, reg_t, reg_t1, universal_ccs, universal_witness,
};
pub use verifier_steps::{eq_instance, eq_step, verifier_steps};

use nebu::Goldilocks;
use nox::TraceRow;

use lens::{Commitment, Opening};

use crate::types::{CCSInstance, CCSWitness, CommitError};

/// All data the prover supplies to verify one axis opening outside the main fold.
pub struct AxisOpening {
    /// 32-byte Lens commitment to the object noun polynomial.
    pub commitment: Commitment,
    /// Evaluation point: binary decomposition of axis address as Goldilocks elements.
    pub point: Vec<Goldilocks>,
    /// Claimed polynomial value at that point.
    pub value: Goldilocks,
    /// Brakedown tensor opening proof.
    pub opening: Opening,
    /// Bytes passed to `LensTranscript::new()` when `Brakedown::open` was called.
    pub transcript_seed: Vec<u8>,
}

/// All data the prover supplies to verify one BBG look opening (pattern 17).
///
/// Identical structure to `AxisOpening`; kept separate so callers cannot
/// confuse axis (noun-tree) and look (BBG dimension) proofs.
pub struct LookOpening {
    /// Brakedown commitment to the BBG dimension polynomial.
    pub commitment: Commitment,
    /// Evaluation point: Goldilocks elements derived from the BBG dimension key.
    pub point: Vec<Goldilocks>,
    /// Claimed polynomial value at that point.
    pub value: Goldilocks,
    /// Brakedown tensor opening proof.
    pub opening: Opening,
    /// Bytes passed to `LensTranscript::new()` when `Brakedown::open` was called.
    pub transcript_seed: Vec<u8>,
    /// The 14 leaves of the BBG root preimage. The circuit recomputes the root
    /// from these (see [`root::root_from_leaves`]) and binds it to the trace
    /// registers r[4], r[11], r[12], r[13] — and binds `leaves.dims[namespace]`
    /// to `commitment`, closing the commitment↔root soundness gap.
    pub leaves: RootLeaves,
    /// BBG namespace of this opening: an index into `leaves.dims`.
    pub namespace: Goldilocks,
}

/// Registers of a trace row as canonical field elements.
pub fn row_regs(row: &TraceRow) -> [Goldilocks; 16] {
    core::array::from_fn(|i| Goldilocks::new(row.r()[i]).canonicalize())
}

/// Build the universal-step witness of every consecutive trace pair.
///
/// For a trace of N rows: N−1 witnesses (pair t covers rows t, t+1). Hash
/// blocks (consecutive tag-15 runs of at least 2 rows) consume one
/// [`HashAux`] each, in trace order; the replay of the claimed rate fills
/// the capacity columns of every pair inside the block. Selectors and the
/// round-constant column are derived from the registers by
/// [`universal_witness`].
///
/// Commit-time gate: every witness must satisfy the universal instance —
/// `Err(CommitError::StepUnsatisfied(t))` names the first pair that does
/// not (an unknown pattern tag, a hash row with an out-of-range round
/// index, or a register file that violates its pattern's constraint).
/// The verifier cannot see a violated Layer-1 row through the relaxed
/// fold; this gate is what makes `commit()` refuse to prove one.
///
/// Returns `Err(CommitError::TraceOverflow)` if `aux` has fewer entries than
/// hash blocks in the trace.
pub fn build_universal_steps_from_trace(
    trace: &[TraceRow],
    aux: &[HashAux],
) -> Result<Vec<CCSWitness>, CommitError> {
    if trace.len() < 2 {
        return Ok(Vec::new());
    }
    // Capacity columns per row index, filled from each block's replay.
    let mut caps: Vec<Option<Capacity>> = vec![None; trace.len()];
    let mut aux_idx = 0;
    let mut i = 0;
    while i < trace.len() {
        if trace[i].r()[0] != 15 {
            i += 1;
            continue;
        }
        let block_start = i;
        while i < trace.len() && trace[i].r()[0] == 15 {
            i += 1;
        }
        if i - block_start < 2 {
            continue;
        }
        let ha = aux.get(aux_idx).ok_or(CommitError::TraceOverflow)?;
        aux_idx += 1;
        let states = replay_states(&ha.rate);
        for (t, row) in trace[block_start..i].iter().enumerate() {
            let k = row.r()[14] as usize;
            let state_k = states.get(k).unwrap_or(&states[23]);
            let state_k1 = states.get(k + 1).unwrap_or(&states[23]);
            caps[block_start + t] = Some(universal::capacity(state_k, state_k1));
        }
    }

    let u = universal_ccs();
    trace
        .windows(2)
        .enumerate()
        .map(|(t, w)| {
            let witness = universal_witness(&row_regs(&w[0]), &row_regs(&w[1]), caps[t].as_ref());
            if selector::is_satisfied(u, &witness) {
                Ok(witness)
            } else {
                Err(CommitError::StepUnsatisfied(t))
            }
        })
        .collect()
}

/// Build the verifier_steps() sequence for every axis row in the trace.
///
/// Scans the trace for rows with tag 0 (axis). For each, the matching entry in
/// `openings` (parallel slice, same order as axis rows) contributes:
///
/// 1. `verifier_steps` — the Brakedown opening is internally sound;
/// 2. commitment binding — the opened commitment equals the four limbs the
///    executor's CallProvider wrote into r[11]-r[14];
/// 3. point binding — the evaluation point is `axis_eval_point(r[5])`, the
///    binary path of the axis address nox navigated, one eq step per bit;
/// 4. value binding — the opened value equals the result particle nox
///    produced (r[7]).
///
/// Openings exist only for prover-active rows (r[11]-r[14] non-zero, i.e.
/// the executor's CallProvider published a noun commitment). Interpreter
/// mode (NullCalls) leaves those registers zero — there is no commitment,
/// hence no opening to verify: such rows consume no entry from `openings`
/// and their result register is bound only by pattern_axis's budget
/// constraint (documented residual). One opening per prover-active axis
/// row, in trace order; extra or missing entries are rejected.
///
/// Returns `Err(CommitError::TraceOverflow)` if `openings` does not have
/// exactly one entry per prover-active axis row,
/// `Err(CommitError::AxisBinding)` if the point length does not match the
/// address or any step is unsatisfied — commit refuses to emit a proof
/// whose axis bindings do not hold.
pub fn build_axis_steps_from_trace(
    trace: &[TraceRow],
    openings: &[AxisOpening],
) -> Result<Vec<(CCSInstance, CCSWitness)>, CommitError> {
    let mut steps = Vec::new();
    let mut opening_idx = 0;
    for row in trace {
        if row.r()[0] == 0 && row.r()[11..15].iter().any(|&v| v != 0) {
            let ao = openings
                .get(opening_idx)
                .ok_or(CommitError::TraceOverflow)?;
            let row_start = steps.len();
            steps.extend(verifier_steps(
                &ao.commitment,
                &ao.point,
                ao.value,
                &ao.opening,
            ));

            {
                // (2) the opened commitment is the one the trace row carries
                let cb = ao.commitment.as_bytes();
                for k in 0..4 {
                    steps.push(eq_step(
                        verifier_steps::read_limb(cb, k),
                        Goldilocks::new(row.r()[11 + k]),
                    ));
                }

                // (3) the opening point is the binary path of the axis address
                let derived = axis_eval_point(row.r()[5]);
                if derived.len() != ao.point.len() {
                    return Err(CommitError::AxisBinding);
                }
                for (&p, &d) in ao.point.iter().zip(derived.iter()) {
                    steps.push(eq_step(p, d));
                }

                // (4) the opened value is the result particle nox produced
                steps.push(eq_step(
                    ao.value,
                    Goldilocks::new(row.r()[7]).canonicalize(),
                ));
            }

            // Strictness gate: every step for this axis row must hold now.
            if steps[row_start..]
                .iter()
                .any(|(i, w)| !selector::is_satisfied(i, w))
            {
                return Err(CommitError::AxisBinding);
            }
            opening_idx += 1;
        }
    }
    if opening_idx != openings.len() {
        return Err(CommitError::TraceOverflow);
    }
    Ok(steps)
}

/// Build the verifier_steps() sequence for every look row in the trace.
///
/// Scans the trace for rows with tag 17 (look). For each, the matching entry in
/// `openings` (parallel slice, same order as look rows) contributes:
///
/// 1. `verifier_steps` — the Brakedown opening is internally sound;
/// 2. value binding — the opened value equals the value nox used (r[7]);
/// 3. point binding — the evaluation point is the hypercube corner of the flat
///    cell index nox read (r[6]), one eq step per bit;
/// 4. leaf binding — the opened commitment equals `leaves.dims[ns]` for the
///    namespace nox read (r[5]);
/// 5. root binding — the root recomputed from the leaves (hemera compression
///    chain, built once per distinct root) equals trace registers r[4], r[11],
///    r[12], r[13].
///
/// 6. statement binding — the recomputed root equals the PUBLIC
///    `Statement.bbg_root` (four LE limbs), one eq step per limb. This is
///    the final link: without it the root registers come from the program's
///    object (witness data) and a prover can fabricate a self-consistent
///    state; with it, object root = recomputed root = public root.
///
/// Together these close the look soundness gap: a prover can no longer open an
/// arbitrary polynomial and claim it is the state the root names.
///
/// `bbg_root` is `Statement.bbg_root`. The zero root is the no-state-read
/// sentinel: a trace containing look rows with a zero `bbg_root` is
/// rejected — a program that reads state must declare its root publicly.
///
/// Returns the eq binding steps and the root-chain universal rows (hemera
/// compressions, one chain per distinct root) separately: they fold into
/// different accumulators.
///
/// Returns `Err(CommitError::TraceOverflow)` if `openings` has fewer entries
/// than look rows, `Err(CommitError::LookBinding)` if a namespace is out of
/// range or any binding constraint is unsatisfied — commit refuses to emit a
/// proof whose look bindings do not hold, rather than deferring rejection to
/// the decider.
#[allow(clippy::type_complexity)]
pub fn build_look_steps_from_trace(
    trace: &[TraceRow],
    openings: &[LookOpening],
    bbg_root: &[u8; 32],
) -> Result<(Vec<(CCSInstance, CCSWitness)>, Vec<CCSWitness>), CommitError> {
    let mut steps = Vec::new();
    let mut rows = Vec::new();
    let mut opening_idx = 0;
    // Roots whose recompute chain is already in `steps` (dedup across looks).
    let mut chained_roots: Vec<[Goldilocks; 4]> = Vec::new();
    for row in trace {
        if row.r()[0] == 17 {
            let lo = openings
                .get(opening_idx)
                .ok_or(CommitError::TraceOverflow)?;
            let row_start = steps.len();
            steps.extend(verifier_steps(
                &lo.commitment,
                &lo.point,
                lo.value,
                &lo.opening,
            ));

            // (2) the opened value is the value nox used
            steps.push(eq_step(
                lo.value,
                Goldilocks::new(row.r()[7]).canonicalize(),
            ));

            // (3) the opening point is the corner of the cell index nox read
            let idx = row.r()[6];
            for (j, &p) in lo.point.iter().enumerate() {
                steps.push(eq_step(p, Goldilocks::new((idx >> j) & 1)));
            }

            // (4) the opened commitment is the leaf of the namespace nox read
            let ns = row.r()[5] as usize;
            let leaf = lo.leaves.dims.get(ns).ok_or(CommitError::LookBinding)?;
            let cb = lo.commitment.as_bytes();
            for (k, &limb) in leaf.iter().take(4).enumerate() {
                steps.push(eq_step(limb, verifier_steps::read_limb(cb, k)));
            }

            // (5) the root recomputed from the leaves matches the trace registers
            let root = root_from_leaves(&lo.leaves);
            if !chained_roots.contains(&root) {
                let (root_rows, computed) = build_root_steps(&lo.leaves);
                debug_assert_eq!(computed, root, "replay diverged from native fold");
                rows.extend(root_rows);
                chained_roots.push(root);
            }
            steps.push(eq_step(root[0], Goldilocks::new(row.r()[4]).canonicalize()));
            steps.push(eq_step(
                root[1],
                Goldilocks::new(row.r()[11]).canonicalize(),
            ));
            steps.push(eq_step(
                root[2],
                Goldilocks::new(row.r()[12]).canonicalize(),
            ));
            steps.push(eq_step(
                root[3],
                Goldilocks::new(row.r()[13]).canonicalize(),
            ));

            // (6) the recomputed root is the public statement root
            if *bbg_root == [0u8; 32] {
                return Err(CommitError::LookBinding);
            }
            for (k, &limb) in root.iter().enumerate() {
                steps.push(eq_step(limb, verifier_steps::read_limb(bbg_root, k)));
            }

            // Strictness gate: every binding for this look must hold now.
            if steps[row_start..]
                .iter()
                .any(|(i, w)| !selector::is_satisfied(i, w))
            {
                return Err(CommitError::LookBinding);
            }
            opening_idx += 1;
        }
    }
    Ok((steps, rows))
}

/// Build universal Poseidon2 rows for the Fiat-Shamir transcript of every axis opening.
///
/// For each prover-active axis row (same predicate as
/// [`build_axis_steps_from_trace`]), produces num_vars × 20 × 60 rows
/// encoding the Poseidon2 permutations inside the Brakedown proximity
/// protocol. Interpreter-mode rows consume no opening.
///
/// Returns `Err(CommitError::TraceOverflow)` if `openings` has fewer entries
/// than prover-active axis rows in the trace.
pub fn build_axis_transcript_steps(
    trace: &[TraceRow],
    openings: &[AxisOpening],
) -> Result<Vec<CCSWitness>, CommitError> {
    let mut steps = Vec::new();
    let mut opening_idx = 0;
    for row in trace {
        if row.r()[0] == 0 && row.r()[11..15].iter().any(|&v| v != 0) {
            let ao = openings
                .get(opening_idx)
                .ok_or(CommitError::TraceOverflow)?;
            steps.extend(build_transcript_steps(
                &ao.transcript_seed,
                &ao.commitment,
                &ao.opening,
            ));
            opening_idx += 1;
        }
    }
    Ok(steps)
}

/// Build universal Poseidon2 rows for the Fiat-Shamir transcript of every look opening.
///
/// For each look row in the trace, produces num_vars × 20 × 60 rows encoding
/// the Poseidon2 permutations inside the Brakedown proximity protocol.
///
/// Returns `Err(CommitError::TraceOverflow)` if `openings` has fewer entries
/// than look rows in the trace.
pub fn build_look_transcript_steps(
    trace: &[TraceRow],
    openings: &[LookOpening],
) -> Result<Vec<CCSWitness>, CommitError> {
    let mut steps = Vec::new();
    let mut opening_idx = 0;
    for row in trace {
        if row.r()[0] == 17 {
            let lo = openings
                .get(opening_idx)
                .ok_or(CommitError::TraceOverflow)?;
            steps.extend(build_transcript_steps(
                &lo.transcript_seed,
                &lo.commitment,
                &lo.opening,
            ));
            opening_idx += 1;
        }
    }
    Ok(steps)
}

/// Reconstruct the Lens evaluation point from an axis address stored in r[5].
///
/// The evaluation point is the binary representation of the address, one bit
/// per dimension, LSB first, as Goldilocks field elements. The address must be
/// ≥ 1 (axis(s, 0) is hash introspection, not a polynomial opening).
pub fn axis_eval_point(addr: u64) -> Vec<Goldilocks> {
    if addr <= 1 {
        return vec![];
    }
    // Strip the leading 1 bit (binary path from root uses bits below MSB).
    let bits = 63 - addr.leading_zeros();
    (0..bits)
        .map(|i| {
            if (addr >> i) & 1 == 1 {
                Goldilocks::ONE
            } else {
                Goldilocks::ZERO
            }
        })
        .collect()
}

/// Convert a `BrakedownLookProvider`'s recorded openings into zheng `LookOpening` structs.
///
/// Call after `nox::reduce()` and before `zheng::commit()`. Drains all accumulated
/// openings from the provider (subsequent calls return empty).
///
/// For each recorded `(namespace, key, value)`:
/// - Decomposes `key` (direct index into `poly.evals`) into the MSB-first
///   multilinear evaluation point over {0,1}^k.
/// - Generates a Brakedown tensor opening proof.
/// - Synthesizes solo root leaves (`RootLeaves::solo`): the provider's one
///   polynomial as `dims[ns]`, every other leaf zero. The program's look object
///   must carry `root_from_leaves(&solo)` in its root limbs — see
///   [`standalone_root`].
pub fn look_openings_from_provider(provider: &nox::BrakedownLookProvider) -> Vec<LookOpening> {
    use lens::brakedown::Brakedown;
    use lens::{Lens, Transcript as LensTranscript};

    let poly = provider.poly();
    let commitment = *provider.commitment();
    let nox_openings = provider.drain_openings();

    let k = poly.evals.len().trailing_zeros() as usize;

    let cb = commitment.as_bytes();
    let commitment_limbs = [
        look_commitment_limb(cb, 0),
        look_commitment_limb(cb, 1),
        look_commitment_limb(cb, 2),
        look_commitment_limb(cb, 3),
    ];

    nox_openings
        .into_iter()
        .map(|nox_op| {
            let idx = nox_op.key.as_u64() as usize;
            // LSB-first binary decomposition: point[j] = bit j of idx.
            // Brakedown folds pairs (evals[2i], evals[2i+1]) using bit 0 first —
            // same convention as axis_eval_point and lens/brakedown opening.
            let point: Vec<Goldilocks> = (0..k)
                .map(|j| {
                    if (idx >> j) & 1 == 1 {
                        Goldilocks::ONE
                    } else {
                        Goldilocks::ZERO
                    }
                })
                .collect();
            // Deterministic transcript seed per (commitment, namespace, key): prevents
            // Fiat-Shamir reuse across different openings of the same polynomial.
            let seed = {
                let mut s = [0u8; 32];
                s[..8].copy_from_slice(&nox_op.key.as_u64().to_le_bytes());
                s[8..16].copy_from_slice(&nox_op.namespace.as_u64().to_le_bytes());
                s[16..].copy_from_slice(&cb[0..16]);
                s
            };
            let mut lt = LensTranscript::new(&seed);
            let opening = Brakedown::open(poly, &point, &mut lt);

            LookOpening {
                commitment,
                point,
                value: nox_op.value,
                opening,
                transcript_seed: seed.to_vec(),
                leaves: RootLeaves::solo(nox_op.namespace.as_u64() as usize, commitment_limbs),
                namespace: nox_op.namespace,
            }
        })
        .collect()
}

/// The root limbs a standalone-provider program must carry in its look object:
/// the solo-leaves root for this provider's commitment under namespace `ns`.
pub fn standalone_root(provider: &nox::BrakedownLookProvider, ns: usize) -> [Goldilocks; 4] {
    let cb = provider.commitment().as_bytes();
    let limbs = [
        look_commitment_limb(cb, 0),
        look_commitment_limb(cb, 1),
        look_commitment_limb(cb, 2),
        look_commitment_limb(cb, 3),
    ];
    root_from_leaves(&RootLeaves::solo(ns, limbs))
}

fn look_commitment_limb(bytes: &[u8], k: usize) -> Goldilocks {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[k * 8..k * 8 + 8]);
    Goldilocks::new(u64::from_le_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lens::brakedown::{Brakedown, MultilinearPoly};
    use lens::{Lens, Transcript as LensTranscript};
    use nox::TraceRow;

    #[test]
    fn witness_has_correct_length() {
        let w = universal_witness(
            &row_regs(&TraceRow::default()),
            &row_regs(&TraceRow::default()),
            None,
        );
        assert_eq!(w.z.len(), Z_LEN);
        assert_eq!(w.z[CONST_IDX], Goldilocks::ONE);
    }

    #[test]
    fn build_from_two_row_trace_gives_one_step() {
        // Default rows are tag-0 (axis) with r8 = r9 = 0: budget r9 = r8 − 1
        // fails, so the pair is unprovable and the gate names it.
        let rows = vec![TraceRow::default(), TraceRow::default()];
        assert!(matches!(
            build_universal_steps_from_trace(&rows, &[]),
            Err(CommitError::StepUnsatisfied(0))
        ));
    }

    #[test]
    fn axis_eval_point_addr_2_is_one_bit() {
        // addr=2 (binary 10): path uses 1 bit (the leading 1 is stripped).
        let pt = axis_eval_point(2);
        assert_eq!(pt.len(), 1);
        assert_eq!(pt[0], Goldilocks::ZERO); // bit 0 of 2 = 0
    }

    #[test]
    fn axis_eval_point_addr_3_is_one_bit() {
        // addr=3 (binary 11): 1 bit below MSB = bit 0 = 1
        let pt = axis_eval_point(3);
        assert_eq!(pt.len(), 1);
        assert_eq!(pt[0], Goldilocks::ONE);
    }

    #[test]
    fn axis_eval_point_addr_5_is_two_bits() {
        // addr=5 (binary 101): bits 0..1 below MSB = [1, 0]
        let pt = axis_eval_point(5);
        assert_eq!(pt.len(), 2);
        assert_eq!(pt[0], Goldilocks::ONE); // bit 0
        assert_eq!(pt[1], Goldilocks::ZERO); // bit 1
    }

    #[test]
    fn axis_eval_point_addr_0_or_1_empty() {
        assert!(axis_eval_point(0).is_empty());
        assert!(axis_eval_point(1).is_empty());
    }

    #[test]
    fn build_axis_steps_from_trace_empty_trace() {
        // Empty trace → no axis rows → empty axis steps.
        let steps = build_axis_steps_from_trace(&[], &[]).unwrap();
        assert!(steps.is_empty());
    }

    #[test]
    fn interpreter_axis_rows_consume_no_openings() {
        // Default rows are tag-0 with zero commitment registers (r11-r14):
        // interpreter mode. No commitment exists, so no opening is owed —
        // and providing one anyway is a count mismatch.
        let trace = vec![TraceRow::default(), TraceRow::default()];
        let steps = build_axis_steps_from_trace(&trace, &[]).unwrap();
        assert!(steps.is_empty(), "no commitment, no opening steps");

        let poly = MultilinearPoly::new(
            [1u64, 2, 3, 4]
                .iter()
                .map(|&v| Goldilocks::new(v))
                .collect(),
        );
        let commitment = Brakedown::commit(&poly);
        let point = vec![Goldilocks::ZERO, Goldilocks::ZERO];
        let value = poly.evaluate(&point);
        let opening = {
            let mut lt = LensTranscript::new(b"axis-test");
            Brakedown::open(&poly, &point, &mut lt)
        };
        let unused = AxisOpening {
            commitment,
            point,
            value,
            opening,
            transcript_seed: b"axis-test".to_vec(),
        };
        assert!(
            matches!(
                build_axis_steps_from_trace(&trace, &[unused]),
                Err(CommitError::TraceOverflow)
            ),
            "an opening no row owes is a count mismatch"
        );
    }

    #[test]
    fn look_openings_from_provider_correct_value_and_count() {
        use crate::ccs::selector::is_satisfied;
        use lens::brakedown::MultilinearPoly;
        use nox::{BrakedownLookProvider, LookProvider};

        // 4-element polynomial: evals[0..3] = 10, 20, 30, 40
        let evals: Vec<Goldilocks> = [10u64, 20, 30, 40]
            .iter()
            .map(|&v| Goldilocks::new(v))
            .collect();
        let provider = BrakedownLookProvider::new(MultilinearPoly::new(evals));

        // Simulate two look calls (key=0 and key=2)
        let _ = provider.look(
            provider.commitment_field(),
            Goldilocks::ZERO,
            Goldilocks::new(0),
        );
        let _ = provider.look(
            provider.commitment_field(),
            Goldilocks::ZERO,
            Goldilocks::new(2),
        );

        let openings = look_openings_from_provider(&provider);
        assert_eq!(openings.len(), 2);

        // key=0 → value=10, LSB-first point=[0,0]
        assert_eq!(openings[0].value, Goldilocks::new(10));
        assert_eq!(openings[0].point, vec![Goldilocks::ZERO, Goldilocks::ZERO]);

        // key=2 (binary 10) → value=30, LSB-first point=[0,1] (bit0=0, bit1=1)
        assert_eq!(openings[1].value, Goldilocks::new(30));
        assert_eq!(openings[1].point, vec![Goldilocks::ZERO, Goldilocks::ONE]);

        // solo leaves carry the commitment as the namespace-0 dimension leaf
        assert_eq!(openings[0].leaves.dims[0][0], provider.commitment_field());

        // All verifier steps must be satisfied for both openings
        for lo in &openings {
            let steps = verifier_steps(&lo.commitment, &lo.point, lo.value, &lo.opening);
            for (i, (inst, wit)) in steps.iter().enumerate() {
                assert!(is_satisfied(inst, wit), "opening step {i} not satisfied");
            }
        }

        // Second call returns empty (provider was drained)
        assert!(look_openings_from_provider(&provider).is_empty());
    }

    /// Execute a real look program: object carries `root` in its four limb
    /// axes, formula is `[17 [[1 ns] [1 key]]]`. Returns the recorded trace.
    fn run_look(
        provider: &nox::BrakedownLookProvider,
        ns: u64,
        key: u64,
        root: [Goldilocks; 4],
    ) -> Vec<TraceRow> {
        use nox::{Reduction, VecTrace, reduce};
        let g = Goldilocks::new;
        let mut ar = Reduction::<1024>::new();
        // object [[l0 | [l1 | [l2 | l3]]] | rest]
        let l: Vec<_> = root.iter().map(|&x| ar.atom(x).unwrap()).collect();
        let inner = ar.pair(l[2], l[3]).unwrap();
        let mid = ar.pair(l[1], inner).unwrap();
        let root_pair = ar.pair(l[0], mid).unwrap();
        let rest = ar.atom(g(0)).unwrap();
        let obj = ar.pair(root_pair, rest).unwrap();
        // formula [17 [[1 ns] [1 key]]]
        let t17 = ar.atom(g(17)).unwrap();
        let t1 = ar.atom(g(1)).unwrap();
        let vns = ar.atom(g(ns)).unwrap();
        let vkey = ar.atom(g(key)).unwrap();
        let nf = ar.pair(t1, vns).unwrap();
        let kf = ar.pair(t1, vkey).unwrap();
        let body = ar.pair(nf, kf).unwrap();
        let formula = ar.pair(t17, body).unwrap();
        let mut trace = VecTrace::default();
        let _ = reduce(&mut ar, obj, formula, 1000, provider, &mut trace);
        trace.0
    }

    #[test]
    fn look_steps_bind_value_point_leaf_and_root() {
        use crate::ccs::selector::is_satisfied;
        use nox::BrakedownLookProvider;

        let evals: Vec<Goldilocks> = [10u64, 20, 30, 40]
            .iter()
            .map(|&v| Goldilocks::new(v))
            .collect();
        let provider = BrakedownLookProvider::new(MultilinearPoly::new(evals));
        let root = standalone_root(&provider, 0);
        let root_bytes = root_to_bytes(&root);

        // Honest run: program reads (ns=0, key=2) against the solo root.
        let trace = run_look(&provider, 0, 2, root);
        assert!(trace.iter().any(|r| r.r()[0] == 17), "trace has a look row");
        let openings = look_openings_from_provider(&provider);
        assert_eq!(openings.len(), 1);
        assert_eq!(openings[0].value, Goldilocks::new(30));
        let (steps, rows) = build_look_steps_from_trace(&trace, &openings, &root_bytes).unwrap();
        for (i, (inst, wit)) in steps.iter().enumerate() {
            assert!(is_satisfied(inst, wit), "honest look step {i} unsatisfied");
        }
        assert_eq!(
            rows.len(),
            14 * hemera::ROUNDS_TOTAL,
            "one root chain of 14 compressions"
        );
        for (i, wit) in rows.iter().enumerate() {
            assert!(
                is_satisfied(universal_ccs(), wit),
                "root row {i} unsatisfied"
            );
        }

        // Wrong root in the program object (the pre-fix convention: raw
        // commitment limbs). The root binding must reject it.
        let cb = provider.commitment().as_bytes();
        let fake_root = core::array::from_fn(|k| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&cb[k * 8..k * 8 + 8]);
            Goldilocks::new(u64::from_le_bytes(buf))
        });
        let trace = run_look(&provider, 0, 2, fake_root);
        let openings = look_openings_from_provider(&provider);
        assert!(
            matches!(
                build_look_steps_from_trace(&trace, &openings, &root_bytes),
                Err(CommitError::LookBinding)
            ),
            "commitment-as-root claim went unnoticed"
        );

        // Tampered opening value: value binding must reject.
        let trace = run_look(&provider, 0, 2, root);
        let mut openings = look_openings_from_provider(&provider);
        openings[0].value = Goldilocks::new(31);
        assert!(
            matches!(
                build_look_steps_from_trace(&trace, &openings, &root_bytes),
                Err(CommitError::LookBinding)
            ),
            "value tamper went unnoticed"
        );

        // Tampered leaf: prover swaps in a different dimension commitment.
        let trace = run_look(&provider, 0, 2, root);
        let mut openings = look_openings_from_provider(&provider);
        openings[0].leaves.dims[0] = [Goldilocks::new(1); 4];
        assert!(
            matches!(
                build_look_steps_from_trace(&trace, &openings, &root_bytes),
                Err(CommitError::LookBinding)
            ),
            "leaf tamper went unnoticed"
        );

        // Statement root mismatch: honest trace and openings, but the public
        // root names a different state.
        let trace = run_look(&provider, 0, 2, root);
        let openings = look_openings_from_provider(&provider);
        let mut wrong_root = root_bytes;
        wrong_root[0] ^= 1;
        assert!(
            matches!(
                build_look_steps_from_trace(&trace, &openings, &wrong_root),
                Err(CommitError::LookBinding)
            ),
            "statement root mismatch went unnoticed"
        );

        // Zero-root sentinel: a program with look rows must declare its root.
        let trace = run_look(&provider, 0, 2, root);
        let openings = look_openings_from_provider(&provider);
        assert!(
            matches!(
                build_look_steps_from_trace(&trace, &openings, &[0u8; 32]),
                Err(CommitError::LookBinding)
            ),
            "look against the zero-root sentinel went unnoticed"
        );
    }
}
