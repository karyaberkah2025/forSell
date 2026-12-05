# forSell Integration Blueprint — aSelf + BedRock

**Status:** source-audit checkpoint; no bulk source import authorized by this document  
**Target:** `karyaberkah2025/forSell`  
**forSell baseline:** `14370c35133d62cde99eb4ec8404c73eb65e01b4`  
**Audit date:** 2026-12-05

## 1. Non-negotiable integration rule

forSell is the convergence repository for existing aSelf and BedRock implementations. It is not a greenfield rewrite. Preserve working source, tests, threat-model boundaries, and exact source lineage. A file is not accepted merely because it was copied or compiles.

Do not delete, rewrite, or silently replace source from either donor. Do not force-push or rewrite donor history. Import one coherent subsystem at a time, with source commit, source path, blob SHA, destination path, dependency map, and test evidence recorded.

## 2. Audited repository identities

| Repository | Ref / commit | Observed state |
|---|---|---|
| aSelf | `main` — `db1d491ac5425f473a8c7aeb064d245f289e950a` | Current default branch; 138 tracked blobs in the inspected tree. |
| aSelf | tested source — `b9ec88f27aa6a6fde8582061c8364137eac70af8` | Exact source commit for Actions run #257; workflow conclusion SUCCESS. |
| aSelf | `integration/green-baseline-run257-2026-11-28` — `833cc8fdd8e8eb407de46d17204e59bf3298d68c` | Contains the tested runtime source plus integration/research records; not identical to current main tree. |
| aSelf | `integration/v27-run173-round14-identity-fixes-2026-11-26` — `9a26cca25f2b78b69af042b114afd414f325990f` | TRUE LINE candidate; must be reconciled at exact SHA before source promotion. |
| aSelf | `integration/v27-r17-review-2026-11-27` — `b919b84cb413d66c9db76def1bf4ae2974fa4bfb` | Review donor only; aSelf's own adjudication says not to fast-forward wholesale. |
| BedRock | `main` — `13fb5487a3fc9bc86f9a6c92e85eb6578a962b3a` | Current default branch; Python control plane, QEMU/KVM launcher, tests, and TLA+ lifecycle model. |
| forSell | `main` — `14370c35133d62cde99eb4ec8404c73eb65e01b4` | Existing Lane L research prototype and inherited content-addressed artifact store. |

## 3. What the evidence actually says

### aSelf

Actions run [#257](https://github.com/karyaberkah2025/aSelf/actions/runs/46022014383), exact SHA `b9ec88f27aa6a6fde8582061c8364137eac70af8`, completed successfully. Its recorded suite was 824 passed, 1 deselected, with declared static security and lifecycle probes passing.

That run explicitly recorded `worker_execution: NOT_EXERCISED` and `final_attestation_bundle: null`. Therefore it is a tested engineering baseline for its declared probe surface, not blanket production acceptance.

The later TRUE LINE engineering record documents production worker-path attempts that reached TCB finalization but failed closed during cleanup/finalization (including STOP_INTENT identity binding and later delegated-leaf cleanup issues). These later revisions are valuable diagnostic/fix candidates, but are not to be promoted wholesale without exact-SHA validation.

### BedRock

The latest inspected full CI run was [#316](https://github.com/karyaberkah2025/BedRock/actions/runs/47485675209), at `ddb24888f4a9cb54ec68809a9793a5ed5fafe4e5`, conclusion SUCCESS. The current HEAD `13fb548...` is a later documentation-only commit relative to that run.

BedRock's CI contains ordinary tests and QEMU/VM tests; its separate TLC workflow has passed on a prior recorded commit. `spec/RunLifecycle.tla` labels itself a draft and explicitly limits which invariants it models. A bounded model check is not a proof of the Python implementation or of all host security properties.

### forSell

The existing `engine/artifact_store.py` is the directly reusable aSelf content-addressed store foundation. The current `engine/core.py` and JSON CLI are a small orchestration prototype; they do not yet provide autonomous retrieval, a production research agent, or the recovered mathematical synthesis/atom engine. Keep them intact for now, but do not mistake them for the canonical aSelf research system.

## 4. Component map and intended ownership

| Capability | Existing source of truth | Integration treatment |
|---|---|---|
| Canonical artifact identity and immutable artifact storage | aSelf `engine/artifact_store.py` | Reuse exact implementation; verify blob identity and tests before extending. |
| Linux worker execution, Bubblewrap, seccomp, cgroup v2, clone3, PIDFD | aSelf `sandbox/` | Preserve as the host execution substrate; import a coherent tested source set with all required policy, native launcher, CI probes, and tests. |
| TCB, systemd identity, run-envelope, attestation, WAL, stop/recovery | aSelf `sandbox/systemd_tcb_*`, `tcb_*`, `run_envelope.py`, `verification/` | Preserve one authoritative host lifecycle and fail-closed recovery contract. TRUE LINE fixes require exact-SHA review and test evidence. |
| VM lifecycle and guest isolation | BedRock `bedrock/drivers.py`, `deploy/bedrock-launch`, systemd policy | Treat as a microVM execution backend candidate, not a second independent host authority. |
| Guest-host capability protocol | BedRock `bedrock/broker.py`, `channel.py`, `supervisor.py` | Reuse protocol concepts and implementation after mapping them to the chosen run authority and a versioned boundary. |
| Durable state, replay, certificate and anchor | aSelf TCB WAL/Ed25519 attestation; BedRock FileLedger/HMAC anchor/cert | Do not run parallel ledgers as competing lifecycle truth. Reconcile semantics, trust roots, key custody, replay and recovery before choosing or adapting formats. |
| Formal lifecycle model | BedRock `spec/RunLifecycle.tla` | Retain as a model artifact; extend only with explicit correspondence between model actions and implementation. |
| Research/synthesis/atoms | Recovered aSelf source and research records | Locate and pin the actual executable source before replacing Lane L's prototype. No fabricated or synthetic substitute. |
| Public API | New Rust crate/service | Any new public API is Rust. Python modules remain reusable implementation components behind a narrow adapter until a tested migration is justified. |

## 5. Proposed system boundary (not yet implemented)

The intended composition is:

1. A single Rust API/control surface accepts versioned requests and exposes stable contracts.
2. The orchestration layer resolves a research/engineering job into immutable artifacts, policy, and execution intent.
3. aSelf's verified host-side execution and TCB responsibilities remain a single trust authority unless a reviewed architecture decision proves a different arrangement.
4. BedRock's QEMU/KVM microVM capability is introduced behind an explicit execution-backend adapter. Its privileged launcher, per-run UID allocation, guest channel, and broker must not create a second conflicting lifecycle authority.
5. Evidence, source identity, worker identity, policy digest, runtime observations, and finalization result are bound into a single auditable receipt.
6. Lane L research/synthesis consumes and emits immutable artifacts; untrusted model-generated code runs only through the selected isolated execution path.

This boundary is a design hypothesis. The exact aSelf TCB ↔ BedRock VM lifecycle adapter is **NOT VALIDATED** and must be proven with source/API mapping and Linux runtime tests before it is called integrated.

## 6. Integration sequence

### Gate A — Recover the canonical aSelf research source
- Inspect all relevant aSelf refs and research records for executable synthesis, mathematical atoms, identity, and verifier implementations.
- Distinguish executable code from research notes, historical result claims, and reconstructed models.
- Pin exact source commits and blob hashes. No source is promoted from a branch name alone.

### Gate B — Freeze runtime donor sets
- Select aSelf baseline files from exact source snapshots.
- Compare TRUE LINE candidate fixes against the tested baseline file-by-file; classify each as KEEP, CHERRY-PICK, REJECT, or NEEDS_RUNTIME_TEST.
- Inspect BedRock's latest launcher, monitor, broker, ledger, install policy, and VM tests as one dependency-connected subsystem.
- Produce import graph, dependency inventory, test-to-invariant map, and conflict register.

### Gate C — Integrate one vertical slice
- Start with exact artifact identity and source provenance.
- Add the selected aSelf execution/TCB subsystem with its native sources, policies, services, dependencies, tests, and CI gates.
- Add BedRock VM execution only through the reviewed adapter contract.
- Preserve source blob IDs and donor test references in a migration manifest.

### Gate D — Validate and promote
- Run deterministic unit tests and static gates first.
- Run Linux host lifecycle and QEMU/KVM tests on a suitable runner; unavailable kernel features are BLOCKED/NOT RUN, never simulated as PASS.
- Run adversarial review against the exact candidate SHA.
- Promote only after all required checks pass and the evidence is attached to that exact SHA.

## 7. Rust API constraint

No new public HTTP/gRPC/CLI service API is to be introduced in Python. The API surface will be Rust, with explicit request/response schemas, versioning, authentication/authorization, bounded payloads, timeouts, idempotency, and structured error semantics. Python is retained for existing aSelf/BedRock modules where it avoids destructive rewrites. Rust-to-Python integration must use a narrow, typed process or IPC boundary; no shell-string command construction and no implicit privilege inheritance.

## 8. Current gate status

| Gate | Status |
|---|---|
| Repository identities and default-branch heads inspected | PASS |
| aSelf #257 source/run identity verified | PASS |
| BedRock latest inspected full CI run identity verified | PASS |
| Existing forSell artifact-store lineage identified | PASS |
| Canonical aSelf research/atom executable source fully recovered | NOT RUN |
| TRUE LINE fixes reconciled against tested baseline | NOT RUN |
| aSelf ↔ BedRock lifecycle/API contract proven | NOT VALIDATED |
| Source import into forSell beyond existing artifact store | NOT STARTED |
| Rust API implemented | NOT STARTED |
| Combined Linux + QEMU runtime validation | NOT RUN |

## 9. Safety rules for subsequent commits

- Never modify donor repositories as part of a forSell import.
- Never replace aSelf or BedRock modules with a newly invented approximation.
- Never call CI green a production-security proof.
- Never weaken fail-closed behavior to make an integration test pass.
- Never merge both lifecycle controllers without a single-owner design.
- Every import must record donor commit, donor blob SHA, destination path, test references, and exact validation result.
