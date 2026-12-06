# FRONTIER forSell — Development OS Integration

forSell is the single integration repository for **aSelf Lane L / Lane P** and **BedRock**. It is not a greenfield replacement implementation.

## Source ownership and exact pins

- **BedRock VM lifecycle:** the directories `bedrock/`, `deploy/`, and `spec/` are exact Git-blob mirrors of `karyaberkah2025/BedRock` commit `07fa16c8a9d4924b846383b4cab90ad1e5e42682`.
- **aSelf Lane P:** the Linux execution backend, run envelope, systemd TCB, clone3 enrollment, seccomp policy, worker identity, WAL/stop recovery, and Ed25519 attestation sources are imported from `karyaberkah2025/aSelf` commit `db1d491ac5425f473a8c7aeb064d245f289e950a`.
- **aSelf Lane L:** the source artifact store and independent report verifier originate from the same aSelf commit. The original artifact-store bytes are retained at `vendor/aself/engine/artifact_store.py`; the active `engine/artifact_store.py` is the hardened derivative with a fixed FRONTIER-CANON-1 golden vector.
- **forSell adapter:** the Rust HTTP API and `forsell_control/` are integration code. They are not represented as donor-authored aSelf or BedRock source.

`integrations/source-pins.json` records upstream commit IDs and Git blob SHA values. Verify byte identity with:

```bash
python scripts/verify_source_pins.py
```

## Runtime boundary

BedRock Monitor is the sole VM lifecycle owner for BedRock runs. The Rust API never calls sudo, QEMU, or systemd directly. It sends bounded JSON to `forsell_control.control_daemon` over a Unix socket. The adapter validates `SO_PEERCRED`, generates run IDs server-side, applies a total request deadline, limits concurrent connections and active runs, and passes the per-run UID to BedRock's guest channel so socket ownership and peer UID are checked.

The control adapter must use sudo to invoke BedRock's fixed root-owned launcher through the narrow donor sudoers rule. Therefore `NoNewPrivileges=yes` and `RestrictSUIDSGID=yes` are intentionally applied to the unprivileged Rust API service, not to the BedRock control adapter. The adapter has a fixed capability bounding set and no network address family beyond Unix sockets.

## Lane L and Lane P

- **Lane L:** deterministic artifact identity, canonical bytes, source provenance and independent structural report checks. `STRUCTURAL_PASS/UNAUTHENTICATED` is not a proof of scientific truth or execution attestation.
- **Lane P:** aSelf's actual Linux sandbox/TCB source is included. `engine/lane_p.py` is the active Lane L→Lane P adapter: it commits source/input as immutable artifact IDs and invokes only the external-TCB backend. Its test rejects a generic host fallback. The execution backend source includes: bubblewrap/cgroup-v2/seccomp execution, run-envelope binding, pinned cgroup identity, TCB admission/finalization, signed observations, and crash-recovery WAL. Its source is included and its unit/contract tests are wired into CI.
- **BedRock:** provides a separate QEMU/KVM VM lifecycle with per-run UID, systemd-enforced resource limits, private namespaces, a default-deny guest broker, and explicit teardown.

**Acceptance status is not inferred from source presence.** The aSelf TCB's host runtime and BedRock's QEMU lifecycle are distinct enforcement paths; the integrated deployment does not claim that both have passed one end-to-end hostile-workload acceptance test. Lane P remains blocked for production acceptance until the delegated-cgroup/systemd/clone3 runtime probe passes on the target kernel. A successful source-pin check or unit suite is not runtime attestation.

## API v1

- `GET /healthz`
- `POST /v1/runs` — starts a configured BedRock guest with the `ping` capability.
- `GET /v1/runs/{run_id}`
- `DELETE /v1/runs/{run_id}` — idempotently returns terminal state for a known run.

The API is deliberately not described as an autonomous research or arbitrary-code-execution service. The present API's only enabled guest capability is ping. aSelf Lane P is included as a separate execution backend and TCB source path; it is not silently claimed to be exposed through the ping-only API.

## Verification

- `.github/workflows/source-pins.yml`: exact donor blob verification.
- `.github/workflows/lane-p-ci.yml`: Lane P source compile and contract tests plus Lane L golden vectors.
- `.github/workflows/bedrock-ci.yml`: BedRock tests and QEMU/KVM VM lifecycle / API integration test.
- `.github/workflows/ci.yml`: Lane L and core regression tests.

Review `integrations/source-pins.json` and the exact Action run attached to the commit. Do not equate unit-test success with host-kernel enforcement or scientific correctness.
