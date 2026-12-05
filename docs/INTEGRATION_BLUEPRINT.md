# forSell Integration Blueprint — aSelf + BedRock

**Status:** active integration; first BedRock subsystem imported, aSelf runtime recovery pending  
**Target:** `karyaberkah2025/forSell`

## 1. Selection decisions

The first executable vertical slice uses **BedRock as the single VM lifecycle and isolation authority** for untrusted workloads. This is an evidence-driven correction to the initial design.

aSelf remains the source for the content-addressed artifact store already present in forSell, research/evidence provenance, and a candidate TCB/independent verifier. aSelf's sandbox/TCB is not active in the execution path until its worker and finalization lifecycle passes exact-SHA runtime tests.

### Why BedRock owns the first runtime slice

- aSelf `sandbox/README.md` explicitly says strict isolation and process-tree termination are not yet accepted end-to-end.
- aSelf run #257 passed its declared suite but recorded `worker_execution: NOT_EXERCISED` and `final_attestation_bundle: null`.
- TRUE LINE's later worker-runtime attempt failed in the real TCB finalization probe. Static gates passed, but the runtime probe failed.
- BedRock run #316 completed its ordinary and QEMU/VM CI jobs successfully. The VM job built a guest kernel/initramfs, installed the privileged launcher, exercised QEMU under a separate UID, and ran VM tests. KVM-specific optional probe was skipped.

This is a scoped validation decision, not a claim that BedRock has been independently security-certified.

## 2. Single-owner rule

For a given run, BedRock Monitor is the only active authority for VM admission, start, destroy, recovery, and epoch. aSelf TCB is not allowed to independently start/stop or recover the same run.

BedRock `Monitor` + `FileLedger` + `FileAnchor` remain one coherent lifecycle subsystem. Do not combine aSelf WAL/TCB state transitions into this run controller without a migration protocol and adversarial crash/replay tests.

## 3. Active BedRock subsystem imported into forSell

Donor: `karyaberkah2025/BedRock@13fb5487a3fc9bc86f9a6c92e85eb6578a962b3a`.

- QEMU drivers: `bedrock/drivers.py`; production path is `SystemdQemuVM`, never `QemuVM` for untrusted workloads.
- lifecycle/recovery: `monitor.py`, `replay.py`.
- state and certificate: `ledger.py`, `file_ledger.py`, `anchor.py`, `cert.py`, `service.py`.
- guest protocol: `broker.py`, `channel.py`, `supervisor.py`.
- privileged boundary: `deploy/bedrock-launch`, `deploy/install.sh`, `deploy/sudoers-bedrock`.
- formal model: `spec/RunLifecycle.tla`, `spec/RunLifecycle.cfg`.
- tests: donor suite under `tests/bedrock/`, with only path/workflow adaptations.

The model is a draft with bounded scope; TLC checks do not prove the Python implementation or kernel configuration.

## 4. aSelf assets selected / held back

| aSelf capability | Decision | Reason |
|---|---|---|
| `engine/artifact_store.py` | KEEP / already present | Canonical content-addressed immutable artifact foundation. |
| research/evidence/provenance | KEEP / evolve | Lane L domain and evidence contract. |
| sandbox execution backend | HOLD | Explicitly not accepted end-to-end in donor README. |
| TCB controller/daemon and WAL | HOLD as candidate | Strong design and Ed25519 components, but worker/finalization runtime evidence is not yet green. |
| independent Ed25519 verifier | Candidate next integration | Could strengthen evidence verification without becoming a second lifecycle authority. |
| canonical mathematical synthesis/atom engine | NOT RECOVERED | No executable synthesis/atom source was found in the inspected trees of the 12 visible aSelf branches; registry describes E1–E6 bounded research and explicitly says canonical source/harness missing. Do not recreate from descriptions. |

## 5. Ledger and cryptographic limits

BedRock's hash-chained ledger detects internal corruption and its optional local HMAC anchor constrains certain rollback cases. A local anchor stored beside the ledger is not an independent monotonic authority. HMAC certificates are symmetric authentication, not Ed25519/public-key signatures. The active slice must not claim remote attestation, TPM-backed anti-rollback, or resistance to a privileged host administrator.

aSelf's external anchor protocol and Ed25519 attestation are candidates for a later independent-verification layer, after their runtime contracts are proven. They must not be mixed into BedRock's lifecycle journal by simply sharing state files.

## 6. Rust API boundary

New public APIs are Rust. The API must not directly launch QEMU or call privileged shell commands. It validates typed requests and hands a job to the BedRock service boundary, which runs under a dedicated non-root identity and uses the fixed sudoers-authorized launcher. No shell-string interpolation; arguments remain an allowlisted argv contract.

## 7. Verification gates

- BedRock unit/contract suite: run by `.github/workflows/bedrock-ci.yml`.
- BedRock QEMU/KVM runtime suite: privileged job in the same workflow; must be PASS, not skipped, on the target candidate.
- TLA+ model: `.github/workflows/bedrock-tlc.yml`; model check is bounded.
- aSelf TCB import: blocked until actual worker execution, finalization, cleanup, attestation, and crash recovery pass on the exact source SHA.
- Rust API: not implemented yet.
- full Lane L research source recovery: not complete.

## 8. Non-negotiable

No source rewrite when donor implementation exists. Preserve donor SHA, tests, and security boundaries. Failed/blocked tests remain visible. One run has one lifecycle owner. A copy is not an integration until its exact candidate commit passes the relevant runtime tests.


## 9. Executable integration checkpoint — 2026-12-05

### BedRock imported into forSell

Donor: `karyaberkah2025/BedRock@13fb5487a3fc9bc86f9a6c92e85eb6578a962b3a`  
Donor Git tree: `f7d3099500d7e645515b608c621d7f01aa847448`

The following donor runtime source is present in forSell: `bedrock/{anchor,broker,cert,channel,drivers,file_ledger,ledger,monitor,replay,service,supervisor}.py`, the fixed launcher and installer under `deploy/`, and the TLA+ lifecycle model under `spec/`. Original donor tests are under `tests/bedrock/`; path changes are documented in `integrations/bedrock/README.md`.

### Runtime evidence on the integrated repository

forSell commit `fc9394fb5818373db11b0660ec74a750e926acc1` passed:
- BedRock unit/contract suite;
- TLC lifecycle model workflow;
- privileged QEMU/KVM workflow, with 37/37 per-run UID/systemd guest/broker/attack tests and 11/11 QEMU hardening/guest tests passing.

The VM workflow provisioned a guest kernel/initramfs, installed the fixed launcher, and exercised the actual systemd + QEMU path. It is stronger evidence than static command-construction tests. It still does not establish resistance to a privileged host administrator, independent remote attestation, or all kernel/systemd versions.

### Rust API and control daemon

The Rust API lives under `api/`; its public surface is:
- `GET /healthz`
- `POST /v1/runs`
- `GET /v1/runs/{run_id}`
- `DELETE /v1/runs/{run_id}`

The API is loopback-only and bearer-token protected. It forwards typed, bounded JSON over a Unix socket. `bedrock/control_daemon.py` checks peer UID via `SO_PEERCRED`; BedRock Monitor remains the only lifecycle authority. The API identity is deliberately not a member of `bedrock-ctl`. Only the non-root BedRock control identity has the narrow sudoers permission to invoke the fixed launcher.

**Current capability boundary:** v1 exposes only `ping` on a fixed operator-provisioned guest image. It does not accept arbitrary code, arbitrary kernel/initramfs paths, file operations, or agent-generated commands. This is a functioning lifecycle/control vertical slice, not a general-purpose execution API.

The Rust workflow has been added for formatting, unit tests, and Clippy. API↔daemon HTTP end-to-end validation and deployment on the owner's target host remain open.

### aSelf mathematical synthesis/atom recovery

The aSelf audit covered all 12 visible branches and inspected the initial repository commit, the tested #257 source snapshot, the green baseline, the mainline consolidation, and TRUE LINE/review candidates. No executable mathematical synthesis/atom source, formal-language implementation, or canonical E1–E6 harness was present in those Git trees. The master registry itself marks the E2 canonical source/harness missing and E6 as bounded partial success. Therefore no language choice can be responsibly inferred and no substitute is being invented. The existing aSelf artifact store is verified byte-for-byte identical to the donor blob `813db39718d66814ef7d93276a1e3464f00bcb3f`.

### Security limitations retained

- BedRock FileAnchor is a local HMAC anchor, not an independent TPM/remote monotonic counter.
- BedRock certificates are HMAC-based, not Ed25519/public-key remote attestation.
- Rust API bearer token and BedRock master key must be provisioned out of band; neither is committed.
- Target-host provisioning and a full API→Unix IPC→systemd launcher→guest round-trip using owner-supplied guest images remain NOT RUN.
- aSelf TCB remains HOLD and must not concurrently own BedRock VM lifecycle.

## 10. aSelf Lane L source seed recovered and integrated

A source package prepared from aSelf main at `db1d491ac5425f473a8c7aeb064d245f289e950a` was found in the project Library: `FRONTIER_Lane_L_aSelf_seed.zip`. Its own source manifest explicitly limits the Lane L import to two independent components and excludes Lane P TCB/execution modules.

Imported:
- `engine/artifact_store.py` — exact aSelf Git blob `813db39718d66814ef7d93276a1e3464f00bcb3f`; already present in forSell.
- `verification/independent_report_verifier.py` — exact aSelf Git blob `bc32dceb90fdf94331aae840b6d5f9219c911441`; added to forSell.
- Added eight deterministic tests in `tests/test_independent_report_verifier.py`.

The verifier independently canonicalizes and validates FRONTIER supervisor report v2, binds stdout/stderr hashes to caller-supplied raw bytes, checks reported containment invariants, and deliberately rejects claims of attested isolation or program correctness. A successful result is explicitly `STRUCTURAL_PASS` with `trust_status=UNAUTHENTICATED`. It is not an OS sandbox verifier or a cryptographic attestation verifier.

The seed manifest excludes `verification/tcb_ed25519_verifier.py`, `sandbox/run_envelope.py`, `sandbox/tcb_ed25519.py`, `sandbox/supervisor_ipc.py`, and `sandbox/execution_backend.py` because they belong to Lane P and/or are bound to the aSelf TCB lifecycle. This separation is retained.

The Library engineering evidence corpus v0.1.2 is a design/specification corpus, not a production dataset: it states 37 acceptance-test specifications, zero executed tests, no production telemetry, and no complete line-by-line original architecture audit. It does not contain the mathematical synthesis/atom executable. The exact mathematical engine remains NOT RECOVERED; no language or implementation is inferred from prose.
