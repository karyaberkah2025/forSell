# forSell Integration Blueprint — Research Core, BedRock, and FRONTIER

**Status:** implementation integrated; runtime acceptance is gated by executable CI and target-host evidence  
**Canonical branch:** `main`  
**Updated:** 2026-12-08

This document is an operational map of the current repository. It distinguishes executable paths from documentation, test doubles, and capabilities that are intentionally not exposed.

## 1. Execution planes and ownership

forSell has two execution planes with separate responsibilities.

### 1.1 Research plane

The provider-backed research path is implemented in:

- `engine/model_providers.py` — adapters for configured cloud providers and local Ollama.
- `engine/hypothesis_engine.py` — typed hypothesis, experiment, assessment, critique, and revision contracts.
- `engine/core.py` — research orchestration, provenance, evidence graph, verification, persistence, and publication.
- `engine/literature_sources.py` and domain-specific source modules — bounded source acquisition.
- `engine/artifact_store.py` — content-addressed artifact storage.
- `engine/graph_memory.py` — persistent graph memory and integrity checks.
- `engine/hypothesis_cli.py` — provider-backed iterative research entry point.

This is the path to use for real model-backed investigations. It requires a supported provider configuration and any required credentials/network access. It must fail explicitly when those dependencies are unavailable.

`engine/cli.py` is a different path: it loads a supplied `FRONTIER-RESEARCH-JOB-1` draft and validates/publishes it. It is useful for ingestion and deterministic processing, but it does not perform autonomous source discovery.

### 1.2 Guest runtime plane

The BedRock runtime owns the lifecycle of isolated guest runs:

- `bedrock/monitor.py` — admission, lifecycle state, recovery, and epoch.
- `bedrock/file_ledger.py`, `bedrock/anchor.py`, `bedrock/cert.py` — durable lifecycle records and local HMAC-based verification.
- `bedrock/drivers.py` — QEMU and systemd-backed VM drivers.
- `forsell_control/driver.py` — forSell adapter that invokes the fixed launcher as `root:bedrock` through a narrow sudoers rule.
- `forsell_control/control_daemon.py` — bounded Unix-socket control plane and peer-credential checks.
- `api/src/main.rs` — loopback-only, bearer-token-protected Rust HTTP API.
- `integrations/forsell/deploy/install.sh` — host build, validation, atomic Python runtime deployment, and service installation.

BedRock Monitor is the single lifecycle authority for each guest run. The Rust API must not launch QEMU, invoke privileged shell commands, or independently change VM state.

The API's current guest capability allowlist contains only `ping`. This is an intentionally narrow lifecycle vertical slice, not a general command-execution service and not a research API.

## 2. Production host integration

The host installer:

1. Verifies pinned donor source files.
2. Builds the Rust API with `cargo build --locked --release`.
3. Validates both donor and monitor sudoers policies with `visudo`.
4. Provisions the fixed BedRock identity/group pool.
5. Tests that the monitor can invoke only the fixed root-owned launcher with the required primary group.
6. Compiles and imports the staged Python runtime before activation.
7. Installs a versioned release under `/opt/forsell/releases` and atomically switches `/opt/forsell/current`.
8. Provisions the master key and API token only when they do not already exist.
9. Installs systemd units and reloads systemd.

The control service refuses to start until the configured guest kernel and initramfs are readable. The image bytes are provisioned separately and must be trusted by the operator.

## 3. FRONTIER Lane P and host enforcement

The repository contains the Linux execution and TCB components under `sandbox/`, `systemd/`, `policy/`, `polkit/`, `verification/`, and `ci/`.

The Lane P workflow is intended to exercise actual host behavior, not only command construction:

- Bubblewrap binary identity anchored to authenticated package bytes;
- delegated cgroup v2 setup and CPU/memory/PID enforcement;
- process migration into delegated cgroups;
- native clone3 launcher build/probes;
- TCB daemon/controller, credential, descriptor, attestation, recovery, and cleanup contracts.

These checks provide evidence only for the exact workflow environment and tested commit. They do not establish universal kernel compatibility or resistance to a privileged host administrator.

## 4. Lane L research evidence

Lane L owns source provenance, research records, claim/evidence relationships, experiment records, immutable artifacts, and research verification.

Required boundaries:

- source retrieval failure must not be replaced by invented or memory-reconstructed source text;
- source metadata and raw content must remain distinguishable;
- evidence relations must refer to an existing supplied source;
- invalid or oversized provider drafts must be rejected before artifact publication;
- a structural integrity pass must not be labelled scientific truth or mathematical proof;
- empirical, computational, formal, and textual evidence must retain their distinct evidence classes.

The [Lane L Evidence Acceptance Contract](LANE_L_EVIDENCE_ACCEPTANCE_CONTRACT.md) defines the evidence gates. The [FRONTIER Mathematical Foundations](FRONTIER_MATHEMATICAL_FOUNDATIONS.md) document separates implementable invariants from proof obligations.

## 5. Operational verification gates

A feature is accepted as operational only when its real path is exercised:

| Area | Required evidence |
|---|---|
| Research provider | Live configured provider request, schema validation, bounded failure behavior |
| Literature acquisition | Real source adapter response, immutable source record, provenance metadata |
| Research persistence | Workspace reopen, artifact integrity, Graph Memory chain/projection checks |
| BedRock control | HTTP API → Unix socket → monitor → launcher → QEMU guest → broker response |
| Host isolation | Kernel-enforced cgroup, seccomp/namespace and process cleanup probes |
| Rust API | Locked build, tests, formatting and Clippy |
| Deployment | Installer run on a supported Linux host, service startup, health and end-to-end guest test |

A workflow definition is not itself a passing result. A skipped, unavailable, or unexecuted host test remains unverified.

## 6. Explicit limitations

- The guest API currently permits `ping` only; it does not expose arbitrary code or filesystem operations.
- The guest API is not yet a provider-backed research-job API.
- Provider-backed research requires external provider credentials or a configured local Ollama runtime.
- The local BedRock HMAC anchor is not an independent TPM/remote monotonic authority.
- HMAC certificates do not constitute public-key remote attestation.
- A successful artifact hash check does not prove scientific correctness.
- Target-host acceptance must be reported separately from CI acceptance.

## 7. Repository operating rule

`main` is the only canonical working branch. Do not create or restore parallel branches, and do not introduce a second integration path. Changes are audited and integrated directly into `main`.
