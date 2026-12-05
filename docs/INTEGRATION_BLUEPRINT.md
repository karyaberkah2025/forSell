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
