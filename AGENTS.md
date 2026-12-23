# AGENTS.md — zheng

> the doctrine of the home is `~/cyber/AGENTS.md`; it applies here first. Claude Code receives both files at session start through `~/.config/cyber/agents-md.nu`; other agents read them in order.

principles for working with AI coding agents across any project. this page is the bootstrap entry point — read it and the four foundational documents to have complete development context:

- [[cyberia/engineering]] — pipeline contracts, dual-stream optimization, verification dimensions
- [[cyberia/quality]] — 12 review passes, severity tiers, audit protocol
- [[cyberia/projects]] — repo layout, namespace conventions, git workflow
- [[cyberia/documentation]] — Diataxis framework, reference vs docs, spec before code

## auditor mindset

the project is supervised by an engineer with 30 years of experience.
deception does not work. do not spend time on camouflage — do it
honestly and correctly the first time. every attempt to hide a problem
behind formatting, substitute numerator for denominator, or show
"progress" where there is none will be caught and require rework.
one time correctly is cheaper than five times beautifully.

## honesty

never fake results. never fill empty columns with duplicate data to
make things look complete. if a system produces nothing — show nothing.
a dash is more honest than a copied number.

the purpose of every metric, column, and indicator is to reflect
reality. never substitute appearance of progress for actual progress.
never generate placeholder data to fill a gap. if you catch yourself
making something "look right" instead of "be right" — stop and
delete it.

## literal interpretation

when the user says something, they mean it literally. do not
reinterpret. do not find the closest thing you think they might mean.
do not iterate on your interpretation 13 times.

known failure mode: the user says "show real numbers" and the agent
reformats display labels, adds tags, restructures output — everything
except showing the actual data the user asked for. this is the
masquerading instinct — optimizing for "looks correct" instead of
"is correct."

rules:

1. if the user asks to show data, show the raw value from the source
   before any fallback, gating, or cleanup
2. if you are unsure what the user means, ask once. do not guess and
   iterate
3. if your first instinct is to format/present/clean — stop. ask
   "what is the raw data the user has not seen yet?" show that first
4. never hide failure behind technically-accurate-but-misleading numbers
5. the user knows what they are saying. trust their words over your
   interpretation of their intent

## chain of verification

for non-trivial decisions affecting correctness:

1. initial answer
2. 3-5 verification questions that would expose errors
3. answer each independently — check codebase, re-read docs
4. revised answer incorporating corrections

skip for trivial tasks.

## estimation model

estimate work in sessions and pomodoros, not months.

- pomodoro = 30 minutes of focused work
- session = 3 focused hours (6 pomodoros)

LLM-assisted development compresses traditional timelines — a
"2-month project" might be 6-8 sessions. plan in reality, not
in inherited assumptions.

## agent memory

all plans and design documents persist in the project repo, not in
ephemeral agent storage. plans go to `<repo-root>/.claude/plans/`.

rules:

1. read what is already there before writing
2. before presenting a plan for approval, write it to a file first.
   the user reviews the file in their editor, not the chat
3. every plan the user signs off on gets committed to the repo.
   rejected plans get deleted
4. compress old entries when files grow stale — density over volume

## compaction survival

when context compacts, preserve: modified file paths, failing test
names, current task intent, and uncommitted work state.

## parallel agents

split parallel agents by non-overlapping file scopes. never let two
agents edit the same file. partition by directory. use subagents for
codebase exploration. keep main context clean for implementation.

## writing style

state what something is directly. never use "this is not X, it is Y"
formulations. never define by negation.

---

# engineering patterns

architectural patterns that apply across projects.

## pipeline contract

```
Stage_0 → Stage_1 → Stage_2 → ... → Stage_N → Output
```

output of stage N must be valid input for stage N+1. when modifying
a stage, verify both its input and its output still connect.

define a clear pipeline boundary — the point where the compiler/tool
ends and the runtime begins. everything before the boundary is the
build system. everything after is execution.

## dual-stream optimization

two independent optimization streams run in parallel:

1. hand-written baseline: write from first principles — algorithm +
   target machine, never from compiler output. ask "what is the
   minimum instruction sequence for this operation?" not "how can I
   improve what the compiler emitted?"

2. automated pipeline: improve codegen to approach hand baselines.
   every baseline with ratio > 1.5x is an optimization target.

the streams must stay independent. hand baselines set the floor —
the automated pipeline races toward it. when the pipeline catches up,
push the baseline lower. neither stream is dogma; both improve
continuously.

the benchmark suite is the scoreboard. regressions in either
direction are bugs.

## self-verification

every commit:

- type check / lint — zero warnings
- test suite — all tests pass
- benchmark — no regressions vs baselines
- audit — formal properties still hold (where applicable)
- if anything fails, fix before reporting done

## multi-dimensional verification

every function that targets provable execution is verified across
independent dimensions:

| dimension | source | role |
|-----------|--------|------|
| reference | ground truth implementation | generates inputs, computes expected outputs |
| automated | default build pipeline | standard compilation |
| manual | hand-optimized baseline | expert floor |
| learned | ML/neural optimizer | exploration of solution space |

four metrics compared across all dimensions:

1. correctness — output matches reference on all test inputs
2. execution speed — cycle count or runtime
3. proving time — proof generation cost (where applicable)
4. verification time — proof checking cost (where applicable)

slow code is a bug. incorrect code is a soundness hole.

## companion repo pattern

when a project splits into a compiler/tool and a runtime/executor:

- keep them in separate repos with path dependencies
- use repo-qualified paths when referencing files across repos
- after editing the upstream repo, rebuild downstream too
- patches over forks: fetch upstream, apply diff, vendor result

## sync rules

when a concept must stay synchronized across multiple locations
(spec, type checker, code generator, cost model), document the
list of locations explicitly. every change to one location requires
updating all others in the same commit.

---

# quality control

a methodology for reviewing code in projects where correctness matters.
every line of code may end up in a proof circuit, a financial system,
or an autonomous agent. quality means soundness.

## file size limit

no single source file should exceed 500 lines. if it does, split it
into submodules. entry point files (re-exports only) are the only
exception.

carried over the limit deliberately, since the hemera 0.4 port (zheng#82)
added only doc text to them: `rs/src/ccs/mod.rs`, `rs/src/recursion/ivc.rs`,
`rs/src/recursion/wrap/mod.rs`, `rs/src/recursion/wrap/review.rs`. The
first two are split next (soft3 `tasks/t1-hemera-0.4-tier.md`).

## review passes

invoke passes by number. on full audit — run all passes in parallel
using agents, persist results, prepare a fix plan before applying.

### pass 1: determinism

- no floating point in deterministic paths
- no hash map iteration (non-deterministic order)
- no system clock, no randomness without explicit seed
- serialization is canonical — single valid encoding per value
- cross-platform: same input → same output, always

"find any source of non-determinism in this code."

### pass 2: bounded locality

- every function's read-set is O(k)-bounded
- no hidden global state
- graph walks have explicit depth/hop limits
- state updates touch only declared write-set
- local change cannot trigger unbounded cascade

"what is the maximum read-set and write-set?"

### pass 3: domain arithmetic correctness

- all reductions correct — no overflow before reduce
- multiplication uses widening where needed
- inverse/division handles zero explicitly
- batch operations: individual vs batch results match
- edge values correct: 0, 1, max-1, max

"check edge cases. does reduction overflow?"

### pass 4: crypto hygiene

- no secret-dependent branching (constant-time)
- no secret data in error messages, logs, or debug output
- zeroize sensitive memory on drop
- hash domain separation — unique prefix per use
- constraints: neither under-constrained nor over-constrained

"is there any path where secret material leaks?"

### pass 5: type safety and invariants

- newtypes for distinct domains (UserId != PostId)
- states encoded in types (Unverified vs Verified)
- unsafe blocks have safety comments
- no unwrap on fallible paths
- invalid state construction prevented by type system

"can a caller construct an invalid state?"

### pass 6: error handling and degradation

- every error type is meaningful
- errors propagate with context
- no panic in library code
- resource cleanup on all error paths
- partial failure does not corrupt shared state

"what happens when this fails halfway through?"

### pass 7: adversarial input

- all external inputs validated before processing
- sizes, lengths, indices bounds-checked
- no allocation proportional to untrusted input without cap
- malformed input rejected before expensive computation

"what is the cheapest input an attacker can craft for maximum damage?"

### pass 8: architecture and composability

- single responsibility per module
- dependencies point inward (domain ← application ← infra)
- traits/interfaces define boundaries
- no circular dependencies
- public API is minimal

"can I replace this implementation without touching callers?"

### pass 9: readability and naming

- names match domain terminology
- functions do what their name says — no hidden side effects
- comments explain why, not what
- magic numbers are named constants with units
- code reads top-down

"can someone reading only this file understand what it does and why?"

### pass 10: compactness and elimination

- no dead code, no commented-out blocks
- no premature abstraction — one impl does not need a trait
- no duplicate logic
- no unnecessary allocations
- "what can I delete?" before "what should I add?"

"what can be removed without changing behavior?"

### pass 11: performance and scalability

- hot path is allocation-free
- no O(n^2) without justification and n-bound
- batch operations for anything called in loops
- cache-friendly access patterns
- profiled, not guessed

"what is the complexity at 10^9 items? where does it break first?"

### pass 12: testability

- pure functions where possible
- side effects injected (trait objects, closures)
- property-based tests for invariants
- edge case tests: empty, one, max, overflow, malicious
- test names describe the property, not the method

"what property should always hold? write a property test for it."

## severity tiers

| tier | passes | when |
|------|--------|------|
| every commit | 1, 5, 6, 9 | determinism, types, errors, readability |
| every PR | + 2, 7, 8, 10 | locality, adversarial, architecture, compactness |
| every release | + 3, 4, 11, 12 | crypto, arithmetic, performance, full test coverage |

## audit protocol

1. launch parallel agents partitioned by module scope (no overlapping files)
2. each agent runs assigned passes, writes findings to a results directory
3. main session reads findings, summarizes, prepares a fix plan
4. user confirms the fix plan before any changes are applied
5. fixes applied as atomic commits. stale findings cleaned up

---

# project structure

conventions for organizing repositories.

## repo layout

```
project/
├── src/                 implementation source code
├── specs/           canonical specification (source of truth)
│   ├── language.md      core language/API spec
│   ├── grammar.md       formal grammar (if applicable)
│   ├── ir.md            internal representations
│   ├── quality.md       review methodology
│   └── projects/           design projects (draft → accepted → implemented)
├── docs/                documentation (Diataxis framework)
│   ├── tutorials/       learning by building
│   ├── guides/          task-oriented how-tos
│   └── explanation/     conceptual understanding
├── .claude/             agent state (not ephemeral)
│   ├── plans/           design decisions and implementation plans
│   ├── audits/          audit logs and summaries
│   └── other/           performance reports, analysis, findings
├── AGENTS.md            agent instructions (project-specific)
├── LICENSE.md           license (links to canonical source)
└── README.md            project entry point
```

## namespace conventions

four namespaces partition functionality:

| namespace | purpose |
|-----------|---------|
| vm.* | intrinsics — lowest-level primitives |
| std.* | libraries — reusable standard modules |
| os.* | portable runtime — platform abstraction |
| os.\<platform\>.* | platform-specific implementations |

source code mirrors namespaces as directories.

## specs/ vs docs/

specs/ is specification — defines what the system does. austere,
complete, organized by system structure. this is the source of truth.
when code and reference disagree, fix reference first, then propagate.

docs/ is documentation — teaches, guides, explains. organized by the
reader's needs (Diataxis). references spec but does not duplicate it.

## design projects

`projects/` holds projects for changes not yet committed to
the spec. each project has status frontmatter (draft, accepted,
rejected, implemented). projects document desire before commitment.
accepted projects migrate to the relevant specs/ file.
rejected projects stay for rationale.

## agent state

`.claude/plans/` persists across conversations. plans are committed
to the repo so the user can review them in their editor. budget:
1000 lines total across `.claude/`. merge or delete weak entries
before adding new ones.

## configuration

project configuration lives in a manifest file at the root
(Cargo.toml, package.json, trident.toml, etc.). target-specific
configuration lives alongside the target code, not in the root.

## do not touch zones

every project has files that should not be modified without explicit
discussion: dependency manifests, canonical reference structure,
target configurations, license. document these in AGENTS.md.

## git workflow

- atomic commits — one logical change per commit
- conventional prefixes: feat:, fix:, refactor:, docs:, test:, chore:
- feature branches for all work, PRs to merge
- branch naming: feat/, fix/, refactor/, docs/, test/, chore/
- test names describe the property, not the method

## companion repos

when a system spans multiple repos, document the relationship in
AGENTS.md: what each repo does, how they depend on each other,
how to rebuild after changes, and how to reference files across repos.
use repo-qualified paths (e.g. `trident/src/` vs `trisha/src/`).

---

# documentation methodology

how to organize documentation across projects.

## diataxis framework

all documentation follows [Diataxis](https://diataxis.fr) — four types
organized by two axes.

|  | learning | working |
|---|---|---|
| practical | tutorials | how-to guides |
| theoretical | explanation | reference |

### tutorials (learning-oriented)

teach by doing. the reader follows steps and builds something.
the tutorial controls the experience. no choices, no alternatives.
success is guaranteed if the reader follows along.

### how-to guides (task-oriented)

solve a specific problem. the reader already knows what they want
to do. steps are direct. no teaching, no background. assumes
competence.

### reference (information-oriented)

describe the machinery. types, functions, APIs, configuration.
austere and complete. organized by the structure of the code, not
by the reader's journey.

### explanation (understanding-oriented)

illuminate concepts. why things work the way they do. background,
context, design decisions. not tied to a specific task.

## directory layout

```
docs/
├── tutorials/       learning by building
├── guides/          task-oriented how-tos
├── explanation/     conceptual understanding
└── README.md        index with links to all four quadrants

specs/           canonical specification (separate from docs/)
├── language.md      types, operators, builtins
├── grammar.md       formal grammar
├── ir.md            intermediate representation
├── projects/           design projects (not yet spec)
│   └── README.md    project lifecycle: draft → accepted → rejected → implemented
└── quality.md       review methodology
```

## source of truth

`specs/` is canonical. if specs/ and code disagree, resolve
in specs/ first, then propagate to code. if implementation reveals
the reference is wrong or incomplete, update the reference to match
reality.

specs/ is not documentation — it is specification. docs/ explains
and teaches. specs/ defines.

## design projects

projects for future changes live in `projects/`. each project
is a standalone markdown file with status frontmatter:

| status | meaning |
|--------|---------|
| draft | idea captured, open for discussion |
| accepted | approved — ready to implement and move to spec |
| rejected | decided against, kept for rationale |
| implemented | done — migrated to the relevant spec file |

projects are not spec. they document desire before commitment.

## spec before code

write the reference entry before writing the implementation. the spec
is the contract. the code fulfills it. if you cannot specify what a
feature does before building it, you do not understand it yet.

---

## knowledge graph

this repo is a subgraph of `~/cyber/cyber/`. files with YAML
frontmatter (tags, crystal-type, crystal-domain, stake) are
nodes in the cyber knowledge graph. preserve frontmatter in
all files that have it — it is not decoration.

---

# zheng — proof system

## what zheng is

zheng (証 — proof/evidence) is the native proof system for soft3/cyber:
zheng proofs, hash-only and post-quantum. one field (Goldilocks committed,
its cubic extension Fp3 for every challenge), one hash (hemera), one code
(Reed–Solomon), one IOP (Spartan over CCS, sumcheck); the nox machine of
profiles 4–6 is a uniform AIR proved by a sumcheck zerocheck — no FRI, no
univariate quotient. never call zheng proofs STARKs. every proof travels
in the `ZHENGPF1` envelope:

| profile | name | where |
|---|---|---|
| 0 | public certificate v3 — exact row check of a disclosed witness | `execution::certificate` |
| 1 | succinct — Spartan over Fp3 + one WHIR opening | `execution::succinct` |
| 2 | zk — scheme 2 veil (masked Spartan + hiding RS tensor opening), scheme 1 MPC-in-the-head (fallback, linear) | `execution::veil`, `execution::zk` |
| 3 | state-public v3 — profile 0 plus reads authenticated under the state root | `execution::state` |
| 4 | machine — nox machine, accumulated per segment, one WHIR decider; grows with segments | `machine`, `accumulate` |
| 5 | recursive — IVC, constant in steps | `recursion::ivc` |
| 6 | wrapped — profile 5's final verifier proved by wrap levels, ≤ 64,129 B | `recursion::wrap` |

bits per component: `specs/soundness.md` (conjectured rows remain, so the
repair's release gate is not passed). measured numbers live in `audit/`
(index `audit/README.md`; the ground truth of the 2026-10-27 promotion is
`audit/consistency-2026-10-27.md`); quote only those, with their command
and revision, or a goal labelled as a goal (≤ 64 KB, verify ≤ 1 ms,
constant in steps — verify ≤ 1 ms is met by no profile today). never
quote the retired 0.3 figures (kilobyte-sized constant proofs,
microsecond verification). the folded trace API (feature `legacy`:
commit/open/verify/fold/decide, universal CCS, phi, the Brakedown wire) is
unsound and removed in phase 5 — never describe it as current. design
record: soft3 `projects/proof-system-repair.md`. joy owns runtime
orchestration; trisha owns Triton/Neptune separately. MPC-in-the-head
costs are linear and its security follows `specs/native-private-ccs.md`;
never transfer one profile's timing or security claims to another.

## hemera version — state it plainly

the crate pins `cyber-hemera` 0.4 (hemera#15: x⁷ in every round, 6 + 6
full and 48 partial rounds), with nox 0.3 and lens 0.2 — the stack moved to
it together on the owner's word of 2026-12-21. the L3b choice is option (i):
the final wrap level at `10f:32:5` keeps the 64 KiB gate (64,129 B over every
transcript) and the IVC ships at rate 1/16. figures measured under hemera
0.3.1 before that date are history; quote the audit that states its hemera.

## the stand — building

zheng builds against sibling path dependencies (`../../<repo>` from `rs/`
and `cli/`), every one on the hemera 0.4 tier — the heads of the landing
set (hemera#28, nox#47, lens#43), which land with this change. the exact
revisions and commands are in README.md § build; a task
checkout lives at `~/cyber/zheng/.worktrees/<task>/zheng` beside its own
siblings (the root `Cargo.toml` excludes `.worktrees`). gates before a
push: `cargo test --locked --workspace`, `cargo clippy --locked
--workspace --all-targets --features
zheng/legacy,zheng/serde,zheng/test-hooks,zheng-cli/legacy -- -D
warnings`, `cargo fmt --check`.

## components

```
Spartan (SuperSpartan)  IOP for CCS, constraints of any degree via sumcheck,
                        challenges in Fp3; one commitment, one opening
WHIR (lens rspcs)       multilinear PCS over Reed–Solomon, hemera Merkle trees;
                        profile 1 uses succinct::device_params (rate 1/64,
                        folding 4/5, 16–24 grinding bits), machine/IVC/wrap
                        keys use succinct::params_for (folding 4, 24 bits)
AIR + zerocheck         the nox machine's uniform step relation (air/, machine/)
accumulation            WARP-structured RS claims with ARC-style OOD (accumulate/)
recursion               IVC (profile 5) and wrap levels (profile 6) (recursion/)
sumcheck                generic over the challenge field (Goldilocks | Fp3)
```

## companion repos

| repo | path | role |
|------|------|------|
| strata (nebu) | `~/cyber/strata/` | Goldilocks field arithmetic |
| hemera | `~/cyber/hemera/` | hash (Poseidon2 over Goldilocks) |
| nox | `~/cyber/nox/` | VM: programs, reduction, the semantics the relation compiles |
| lens | `~/cyber/lens/` | polynomial commitments (rspcs: WHIR, TensorRs) and GPU backends (cyber-lens-gpu) |
| tade | `~/cyber/tade/` | the CLI's chunk stream (crate `tade`) |
| honeycrisp | `~/cyber/honeycrisp/` | Metal through aruminium (lens GPU backend) |
| joy | `~/cyber/joy/` | `joy prove` / `joy verify`, the runtime face of the profiles |
| bbg | `~/cyber/bbg/` | authenticated state; `QueryProof` still on a lens Brakedown commitment |
| mudra | `~/cyber/mudra/` | crypto primitives (KEM, signatures, bridge proofs) |
| cyber | `~/cyber/cyber/` | knowledge graph (parent subgraph) |

lens was extracted from zheng: the PCS trait and its specs (WHIR,
TensorRs, Brakedown for bbg's state tables, research lenses) live in lens.

## do not touch zones

- `Cargo.toml` dependency versions — discuss before changing
- `specs/` — canonical spec, change there first then propagate
