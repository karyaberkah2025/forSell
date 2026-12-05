# FRONTIER — Lane L Research & Intelligence Engine

Lane L is the research-domain subsystem: it captures sources, models claims,
connects evidence, records experiments, verifies structural integrity, and
publishes reproducible research bundles. It is not an execution supervisor,
operating-system sandbox, privileged launcher, or TCB implementation.

## Implemented components

- `engine/artifact_store.py`: FRONTIER-CANON-1 deterministic content-addressed persistence.
- `engine/domain.py`: immutable source, claim, evidence-link, experiment, and result records.
- `engine/provenance.py`: source snapshot digest and artifact-reference checks.
- `engine/evidence.py`: evidence graph with referential-integrity invariants.
- `engine/verifier.py`: independent structural and provenance verification.
- `engine/research.py`: deterministic research bundle serialization.
- `engine/core.py`: executable research orchestration pipeline with explicit stages.
- `engine/cli.py`: JSON-driven command-line execution.

## Run an end-to-end research job

Python 3.11+, standard library only:

```bash
python -m engine.cli examples/demo_job.json \
  --store .frontier-artifacts \
  --output research-execution.json
```

The command captures source text into immutable artifacts, constructs claims
and evidence links, assembles an experiment/result bundle, independently
verifies it, and publishes the bundle only after a PASS verdict.

The included demo uses synthetic data. It proves the execution path works; it
is not a real external research result and performs no web search.

## Provider architecture

`ResearchIntelligenceCore` consumes a `ResearchProvider` contract:
`research(ResearchRequest) -> ResearchDraft`. Retrieval and reasoning agents
must return source snapshots, atomic claims, explicit evidence relations, and
limitations. Provider output is untrusted and is validated before publication.
This adapter boundary is where external search, Qwen, and Claude integrations
will be connected. The current CLI provider loads a structured JSON draft and
does not pretend to perform autonomous discovery.

## Core invariants

1. Every domain identifier is a 64-character lowercase SHA-256 digest.
2. Source bytes are stored canonically and checked against their declared digest.
3. Every claim must have at least one explicit evidence link.
4. Evidence links must resolve to captured claims and sources.
5. Research results may reference only declared graph records and experiments.
6. Contradictory evidence remains explicit and is not silently discarded.
7. A bundle is published only after independent verification passes.
8. Identical canonical jobs produce the same content-addressed bundle ID.
9. Research data and reasoning never grant execution privileges.

## Verification semantics

A `PASS` means implemented structural and byte-integrity checks passed. It
does **not** prove source authenticity, factual truth, logical soundness,
absence of bias, or scientific correctness. Formal proof obligations are
tracked separately in `docs/VERIFICATION.md`.

## Boundaries

- **Lane L / forSell:** source provenance, claims, evidence, experiments,
  research artifacts, orchestration, and Lane L verification.
- **Lane P / aSelf:** execution lifecycle, supervisor, TCB, and execution attestations.
- **BedRock:** isolation and enforcement of execution boundaries.

Lane L may propose a plan. It cannot authorize privileged execution or weaken
Lane P / BedRock policy.

## Tests

```bash
python -m unittest discover -s tests -v
```

See `docs/CORE.md` for operational semantics, `docs/ARCHITECTURE.md` for
domain boundaries, and `docs/VERIFICATION.md` for proof obligations.
