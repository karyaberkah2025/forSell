# Lane L Architecture Specification

## 1. Purpose

Lane L is a research and intelligence subsystem that transforms captured
sources into traceable claims, evidence relationships, experiments, and
reproducible research results.

## 2. Domain entities

| Entity | Responsibility | Identity |
|---|---|---|
| SourceSnapshot | Captured source metadata and content digest | source_id |
| Claim | Atomic, scoped proposition | claim_id |
| EvidenceLink | Typed relation from source to claim | link_id |
| Experiment | Protocol, inputs, environment, execution interval | experiment_id |
| ResearchResult | Bounded synthesis over claims, sources, experiments | result_id |

Identifiers are content-derived, domain-separated SHA-256 digests. Any future
schema change that changes identity semantics must introduce a new identity
version rather than silently reinterpret existing identifiers.

## 3. Graph semantics

A claim may have multiple evidence links. Relations are SUPPORTS,
CONTRADICTS, and CONTEXTUALIZES. Contradictory evidence remains explicit.
The system must not collapse a contested claim into a binary true/false state.

Current claim statuses:
- SUPPORTED: at least one supporting link and no contradicting link.
- CONTRADICTED: at least one contradicting link and no supporting link.
- CONTESTED: both supporting and contradicting links exist.
- UNASSESSED: neither relation exists.

These are evidence-structure labels, not truth judgments.

## 4. Trust boundaries

Lane L consumes source bytes and metadata as untrusted input. The artifact
store provides integrity and no-clobber persistence within its documented
filesystem threat model. The verifier checks internal consistency. Neither
component authenticates the publisher of a source unless a future trust
provider explicitly implements and validates that policy.

No Lane L component may:
- launch processes with elevated privileges;
- control VM, QEMU, systemd, cgroups, or host sandbox lifecycle;
- create or modify BedRock security policy;
- treat model confidence as authorization;
- claim source truth solely from a hash or signature.

## 5. Determinism and reproducibility

The research bundle uses canonical JSON serialization. Experiment records
must identify protocol, inputs, environment, and timestamps. Future runners
must additionally record exact tool versions, code revision, random seeds,
external dataset digests, and nondeterministic settings before claiming
bit-for-bit reproducibility.

## 6. Failure behavior

Invalid identifiers, malformed domain records, dangling graph references,
digest mismatches, and missing result references fail closed. Contradictory
evidence is a warning/status, not a structural failure. Missing provenance
must never be silently synthesized.
