# FRONTIER — forSell Integration Workspace

forSell is the convergence repository for the existing aSelf and BedRock systems. It is **not a greenfield rewrite** and the current Lane L code is not yet the canonical recovered research/synthesis engine.

## Integration objective

Preserve and integrate functioning source from:

- **aSelf:** artifact identity, Linux worker execution, sandboxing, TCB, lifecycle, recovery, attestation, verification, and recovered research/synthesis assets.
- **BedRock:** QEMU/KVM microVM isolation, per-run identity, capability broker, guest-host channel, durable ledger/anchor, and lifecycle model.
- **forSell:** the integration target, source provenance, research-domain interfaces, and eventual Rust API/control surface.

The source audit, exact donor references, evidence limits, proposed subsystem ownership, and integration gates are recorded in [docs/INTEGRATION_BLUEPRINT.md](docs/INTEGRATION_BLUEPRINT.md).

## Existing code in forSell

- `engine/artifact_store.py`: FRONTIER-CANON-1 content-addressed artifact store inherited from aSelf.
- `engine/domain.py`, `provenance.py`, `evidence.py`, `verifier.py`, `research.py`: Lane L domain and evidence prototype.
- `engine/core.py`, `engine/cli.py`: JSON-driven orchestration prototype.

**Important limitation:** the current demo job is synthetic. The current provider loads a supplied JSON draft; it does not autonomously search the web or perform model-based research. The recovered aSelf registry describes E1–E6 research, but the executable canonical synthesis/atom engine has not yet been located and pinned in the inspected repository trees. Do not treat the current prototype as its replacement.

## Integration constraints

1. Reuse donor implementations; do not recreate them from descriptions.
2. Keep exact donor commit/blob provenance and original tests with every imported subsystem.
3. Maintain one authoritative host lifecycle/TCB. Do not let aSelf and BedRock independently control the same run without a reviewed adapter contract.
4. Keep fail-closed security and recovery behavior; never relax a gate just to obtain a green test.
5. New public API surfaces must be implemented in **Rust**. Existing Python components may remain behind a narrow typed IPC/process boundary until a tested migration is justified.
6. Treat CI results as scoped evidence, not blanket production-security acceptance.

## Current work state

- Source audit and integration blueprint: recorded.
- Bulk aSelf/BedRock source import: not started.
- Canonical aSelf synthesis/atom source recovery: pending.
- aSelf ↔ BedRock lifecycle adapter: not validated.
- Rust API: not started.

## Local prototype test command

```bash
python -m unittest discover -s tests -v
```

See [docs/INTEGRATION_BLUEPRINT.md](docs/INTEGRATION_BLUEPRINT.md) before changing subsystem ownership or importing donor source.
