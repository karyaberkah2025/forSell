# BedRock subsystem integration

**Donor:** `karyaberkah2025/BedRock`  
**Donor ref:** `main`  
**Donor commit:** `13fb5487a3fc9bc86f9a6c92e85eb6578a962b3a`

## Imported executable components

The following source files are imported without changing their implementation:

- `bedrock/drivers.py` — QEMU process driver and production `SystemdQemuVM` backend.
- `bedrock/broker.py` — bounded, default-deny capability broker.
- `bedrock/channel.py` — Unix-domain guest/host framing and bounded response path.
- `deploy/bedrock-launch` — privileged launcher; validates run IDs, owns per-run UID allocation, and constructs constrained transient systemd units.
- `deploy/install.sh` and `deploy/sudoers-bedrock` — installation and narrow launcher command policy.
- `spec/RunLifecycle.tla` and `.cfg` — donor lifecycle model/configuration.
- `docs/BEDROCK_THREAT_MODEL.md` — donor threat model.

Original donor blob SHAs are retained in `manifest.json`. The launcher is retained as executable mode.

## Deliberately not imported into the active runtime

The following donor components are not active in the integrated control path:

- `bedrock/monitor.py`, `service.py`, `supervisor.py`
- `bedrock/ledger.py`, `file_ledger.py`, `anchor.py`, `replay.py`, `cert.py`

They form a second admission/lifecycle/recovery/ledger authority. aSelf TCB is selected as the single host execution authority. Running both controllers for the same run would create split-brain state and competing recovery decisions. Their donor implementations remain available in the BedRock repository and are not deleted or rewritten.

BedRock's `QemuVM` is explicitly DEV/TEST ONLY. Production integration must use `SystemdQemuVM` and the privileged launcher; the Rust control plane must never expose the development driver to untrusted jobs.

## Validation

The imported broker, channel, launcher contract, and QEMU command-construction tests are run independently in `.github/workflows/bedrock-ci.yml`. These tests do not claim that QEMU/KVM guest execution or the aSelf TCB ↔ BedRock adapter is integrated. Those require a privileged Linux/KVM runner and dedicated end-to-end validation.

## Source identity

See `manifest.json` under `integrations.bedrock` for the exact source commit and per-file source/destination blob hashes.
