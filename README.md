# FRONTIER — Lane L Research & Intelligence Engine

Lane L owns research-domain data and the integrity of research evidence. It is
not an execution supervisor, operating-system sandbox, privileged launcher, or
TCB implementation.

## Current implementation

- `engine/artifact_store.py`: deterministic canonical JSON and
  content-addressed artifact persistence (FRONTIER-CANON-1).
- `engine/domain.py`: immutable source, claim, evidence-link, experiment, and
  research-result records.
- `engine/provenance.py`: source snapshot digest and artifact-reference checks.
- `engine/evidence.py`: evidence graph with referential-integrity invariants.
- `engine/verifier.py`: independent structural and provenance verification.
- `engine/research.py`: deterministic research bundle serialization.

## Domain flow

```text
Source ingestion -> immutable SourceSnapshot -> Artifact Store
                                  |
Claim authoring -> Claim ---------+-> EvidenceLink -> EvidenceGraph
                                  |
Experiment protocol + inputs -----+
                                  |
                         ResearchResult
                                  |
                    Independent Lane L Verifier
                                  |
                    Canonical Research Bundle
```

## Core invariants

1. Every identifier is a 64-character lowercase SHA-256 digest.
2. Source content is checked against its declared digest.
3. Evidence links must reference existing claims and source snapshots.
4. Research results may reference only declared graph records and experiments.
5. Canonical serialization is deterministic for the same logical bundle.
6. Conflicting evidence is represented, not silently discarded.
7. Verification reports structural failures separately from warnings.
8. Research data and reasoning never grant execution privileges.

## Verification semantics

A `PASS` means the implemented structural checks passed. It does **not**
prove source authenticity, factual truth, logical soundness of an argument,
absence of bias, or scientific correctness. A digest proves byte integrity
relative to the expected digest, not the truth of the bytes.

The current verifier is deterministic software validation, not a formal proof
assistant. Formal guarantees require explicit specifications, proof
obligations, and independently checked proofs for selected critical properties.

## Boundaries

- **Lane L / forSell:** source provenance, claims, evidence, experiments,
  research artifacts, reproducible analysis records, and Lane L verification.
- **Lane P / aSelf:** execution lifecycle, supervisor, TCB, and execution
  attestations.
- **BedRock:** isolation and enforcement of execution boundaries.

Lane L may propose a plan. It cannot authorize privileged execution or weaken
Lane P / BedRock policy.

## Development

Python 3.11+; runtime dependencies: Python standard library only.

```bash
python -m unittest discover -s tests -v
```

## Status

This repository is an actively developing foundation. Passing unit tests are
necessary but not sufficient for a claim of provable correctness. See
`docs/ARCHITECTURE.md` and `docs/VERIFICATION.md` for the design and proof plan.
