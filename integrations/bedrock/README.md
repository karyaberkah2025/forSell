# BedRock subsystem integration

**Donor:** `karyaberkah2025/BedRock`  
**Donor ref:** `main`  
**Donor commit:** `13fb5487a3fc9bc86f9a6c92e85eb6578a962b3a`

## Selected runtime and ownership

BedRock is the active owner of the VM lifecycle for untrusted workloads in the first integrated vertical slice. Its `Monitor` owns admission, start, destroy, boot recovery, epoch invalidation, and replay of its event ledger. `SystemdQemuVM` delegates privileged operations to the fixed launcher; each run receives a dedicated UID/GID, transient systemd unit, resource limits, private network/PID/IPC namespaces, restricted devices, and a bounded QEMU configuration. Guest I/O is mediated by a per-run capability broker over a Unix socket.

Production code must use `SystemdQemuVM` through `build_monitor`; `QemuVM` is explicitly DEV/TEST ONLY. The fixed launcher is installed by `deploy/install.sh` and authorized only through the narrow `deploy/sudoers-bedrock` rule.

## Imported executable source

- `bedrock/anchor.py`, `cert.py`, `file_ledger.py`, `ledger.py`, `monitor.py`, `replay.py`, `service.py`, `supervisor.py`
- `bedrock/broker.py`, `channel.py`, `drivers.py`
- `deploy/bedrock-launch`, `deploy/install.sh`, `deploy/sudoers-bedrock`
- `spec/RunLifecycle.tla`, `spec/RunLifecycle.cfg`
- `docs/BEDROCK_THREAT_MODEL.md`

The code is imported from the exact donor commit above. The only test changes are path relocation into `tests/bedrock/` and CI filename/path updates; behavior assertions remain donor assertions except the prior UID guard test, which now checks the launcher's 128-ID pool directly because aSelf owns no active lifecycle in this vertical slice.

## Why aSelf TCB is not the active lifecycle owner yet

aSelf's own `sandbox/README.md` states strict isolation and process-tree termination were not yet accepted end-to-end. Its successful baseline run #257 explicitly did not exercise worker execution or produce a final attestation bundle. Later TRUE LINE runtime attempts failed closed during TCB finalization/cleanup. Its TCB/worker implementation is retained as a donor candidate for independent attestation and future replacement only after exact-SHA runtime acceptance. It must not concurrently control a BedRock run.

## Ledger and attestation limitation

BedRock's current `FileLedger` uses a hash chain and optional local HMAC anchor. This provides corruption detection and a constrained crash-recovery contract; a local anchor is not equivalent to an independent TPM/remote monotonic counter, and HMAC certificates are not public-key signatures. Do not describe these as protection against a privileged host administrator or as a production-grade remote attestation chain.

## Validation

- `tests/bedrock/` retains the donor unit, broker, ledger, launcher, and guest-isolation tests.
- `.github/workflows/bedrock-ci.yml` runs the unit suite and a privileged QEMU/KVM job that provisions the guest kernel/initramfs and exercises the systemd launcher path.
- `.github/workflows/bedrock-tlc.yml` runs the donor lifecycle model check.

A green unit suite alone does not prove the VM path. The VM job must complete on the exact candidate SHA before the backend is accepted.
