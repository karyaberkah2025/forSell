# forSell — Research Core and Controlled Runtime

forSell is a research execution system with two deliberately separate execution planes:

1. **Research Core** — provider-backed research, source acquisition, evidence graphs, bounded experiments, verification, immutable artifacts, and persistent Graph Memory.
2. **BedRock runtime** — a constrained Linux guest lifecycle managed by BedRock Monitor, exposed through a loopback-only Rust API and a Unix-socket control daemon.

These planes are not interchangeable. A successful guest lifecycle request does not mean an autonomous research job was executed.

## Research execution

The provider-backed hypothesis workflow is exposed through:

```bash
python -m engine.hypothesis_cli request.json \
  --artifact-dir /var/lib/forsell/research-workspace \
  --provider openai
```

Supported provider adapters are defined in `engine/model_providers.py`. Credentials are supplied through the provider's environment configuration; never place API keys in request JSON or commit them to the repository.

The request schema is `FORESELL-HYPOTHESIS-REQUEST-1`. The engine validates structured hypotheses, experiment plans, execution results, critiques, revisions, and provenance. Literature acquisition is bounded and depends on the configured source adapters and network availability.

The separate `engine.cli` workflow accepts an explicit `FRONTIER-RESEARCH-JOB-1` draft. It validates and publishes a supplied draft; it is **not** autonomous discovery.

## Persistence

Use a durable workspace path for production:

- content-addressed source and research artifacts;
- SQLite Graph Memory with an append-only event history;
- integrity and projection verification;
- backup support.

A container's writable layer is not durable storage. Mount a persistent volume at the workspace path when deploying in an ephemeral container environment.

## BedRock runtime

The Rust API is loopback-only and bearer-token protected. The API delegates lifecycle operations to `forsell_control.control_daemon`; the daemon delegates VM lifecycle ownership to BedRock Monitor.

The current public guest capability is deliberately limited to `ping`. It is not a general-purpose remote shell, arbitrary-code execution API, or research-job endpoint.

The production host installer is:

```bash
sudo sh integrations/forsell/deploy/install.sh
```

It verifies pinned sources, builds the Rust API with the committed Cargo lockfile, validates sudoers policy, stages and smoke-tests a versioned Python runtime, then atomically switches `/opt/forsell/current`. The BedRock service requires provisioned guest kernel and initramfs images at:

- `/var/lib/bedrock/img/vmlinuz`
- `/var/lib/bedrock/img/initramfs.gz`

After installing the images, start the services:

```bash
sudo systemctl enable --now bedrock-control.service forsell-api.service
curl -fsS http://127.0.0.1:8080/healthz
```

The installer requires a Linux host with systemd, sudo/visudo, Python 3, Rust/Cargo, OpenSSL, and the required BedRock host tools. The QEMU/KVM guest path additionally requires a usable KVM/QEMU environment.

## Evidence and assurance boundaries

- Content hashes establish byte identity, not source authenticity or scientific truth.
- Structural verification is not a mathematical proof.
- A passing unit test is evidence for the tested behavior, not proof of all runtime behavior.
- A configured cgroup is not proof of kernel enforcement; use the host-enforcement CI gates.
- BedRock's local HMAC anchor is not an independent TPM-backed monotonic counter.
- BedRock HMAC certificates are not public-key remote attestation.
- The current Rust guest API exposes only the bounded `ping` capability.

See:

- [Integration blueprint](docs/INTEGRATION_BLUEPRINT.md)
- [FRONTIER mathematical foundations](docs/FRONTIER_MATHEMATICAL_FOUNDATIONS.md)
- [Lane L evidence acceptance contract](docs/LANE_L_EVIDENCE_ACCEPTANCE_CONTRACT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [BedRock threat model](docs/BEDROCK_THREAT_MODEL.md)

## Repository workflow

The canonical development branch is `main`. Runtime and research changes are integrated directly into `main`; do not create parallel working branches or use pull requests as an alternate integration path.
