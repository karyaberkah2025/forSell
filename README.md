# FRONTIER — forSell integration workspace

forSell is the convergence repository for the existing aSelf and BedRock systems. It is **not a greenfield rewrite**.

## Selected system ownership

- **aSelf:** exact FRONTIER-CANON-1 artifact store and Lane L independent structural report verifier. Its sandbox/TCB remains a candidate for later independent verification; it is not the active VM lifecycle owner because its baseline did not exercise production worker execution and later runtime finalization attempts failed closed.
- **BedRock:** active first vertical slice for untrusted VM lifecycle—QEMU/KVM, dedicated per-run UID/GID, fixed privileged launcher, systemd resource/security properties, monitor/replay, file ledger/anchor, capability broker, and guest-host Unix channel.
- **Rust API:** public HTTP control surface. Python BedRock controller is reachable only through a bounded Unix socket with peer-UID validation. The API is loopback-only and bearer-token protected.

A run has exactly one lifecycle owner: BedRock Monitor. aSelf TCB must not concurrently start, stop, or recover the same VM.

## Imported and validated components

- engine/artifact_store.py is byte-for-byte the same Git blob as aSelf main (813db39718d66814ef7d93276a1e3464f00bcb3f).
- verification/independent_report_verifier.py is imported byte-for-byte from aSelf main (bc32dceb90fdf94331aae840b6d5f9219c911441). It validates canonical report structure, raw stream hashes, and reported containment invariants; its result is STRUCTURAL_PASS/UNAUTHENTICATED, not an attestation.
- BedRock runtime source and tests are imported under bedrock/, deploy/, spec/, and tests/bedrock/.
- api/ contains the Rust HTTP API.
- bedrock/control_daemon.py implements the private Unix-socket control boundary.
- deploy/bedrock-control.service and deploy/forsell-api.service define separate service identities.

## API v1

- GET /healthz
- POST /v1/runs — start a fixed, configured guest with the ping capability.
- GET /v1/runs/{run_id} — inspect run state.
- DELETE /v1/runs/{run_id} — stop/finalize the VM.

The initial capability allowlist intentionally contains only ping. This is a real VM lifecycle/control slice, **not yet an arbitrary-code execution or autonomous agent API**. The guest kernel/initramfs are provisioned by the operator and are never supplied by an API caller. Remote exposure requires a trusted TLS/authentication proxy; the Rust server refuses non-loopback binds.

See [API deployment and contract](api/README.md), [BedRock integration](integrations/bedrock/README.md), and the [integration blueprint](docs/INTEGRATION_BLUEPRINT.md).

## Research Core status

engine/core.py and the JSON CLI remain a Lane L orchestration prototype. The demo job is synthetic and does not perform autonomous retrieval or model-based research. The inspected aSelf branch trees, source registry, Lane L seed, and engineering evidence corpus did not expose the canonical mathematical synthesis/atom executable or source harness. The evidence corpus labels its 37 acceptance tests SPECIFIED_NOT_EXECUTED and reports zero executed tests. Do not replace the missing engine with a fabricated reconstruction.

## Verification

- BedRock unit/contract suite: .github/workflows/bedrock-ci.yml
- BedRock privileged QEMU/KVM runtime suite: same workflow's vm-tests job
- BedRock TLA+ lifecycle model check: .github/workflows/bedrock-tlc.yml
- Rust API formatting, tests and Clippy: .github/workflows/rust-api-ci.yml
- Lane L prototype and independent report verifier tests: .github/workflows/ci.yml

CI evidence is scoped to the tests actually run. It is not a blanket production-security certification. See manifest.json for exact source commits and status.
