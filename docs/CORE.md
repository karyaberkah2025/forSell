# Research Intelligence Core — Operational Contract

## Objective

Execute one bounded research job from a provider-produced draft through
immutable source persistence, evidence graph construction, independent
verification, and content-addressed publication.

## Execution stages

1. **ACCEPTED** — validate request fields.
2. **DRAFT_ACQUIRED** — invoke the configured ResearchProvider.
3. **SOURCES_PERSISTED** — canonicalize each captured source and persist it
   through FRONTIER-CANON-1.
4. **EVIDENCE_GRAPH_BUILT** — construct claims and explicit source-to-claim
   relations. Missing evidence references fail closed.
5. **RESULT_ASSEMBLED** — assemble experiments and the research result.
6. **VERIFIED** — verify graph invariants, result references, and stored source
   bytes. A failed verification prevents publication.
7. **PUBLISHED** — publish the canonical bundle only after PASS.

## Provider contract

A ResearchProvider implements `research(ResearchRequest) -> ResearchDraft`.
It is the adapter boundary for retrieval and reasoning systems. Provider output
is untrusted input and must return captured source material, source metadata,
atomic claims, explicit evidence relations, and limitations.

The command `python -m engine.cli` currently uses `InlineDraftProvider` and
accepts a researcher-supplied JSON draft. This is a real persistence and
verification path, but it does not perform internet search or autonomous
literature discovery.

The separate `engine.hypothesis_cli` path uses the configured provider
adapters in `engine/model_providers.py` and the literature adapters in
`engine/literature_sources.py`. It can call configured reasoning services and
supported literature indexes when the required credentials, network access,
and provider settings are present. These are deployment prerequisites, not
guaranteed by the inline CLI. Provider output remains untrusted and is checked
against the application contracts.

## Failure and publication semantics

- Invalid or incomplete drafts are rejected.
- Every claim requires at least one explicit evidence link.
- Evidence source indices must resolve to a captured source.
- Source bytes are stored before they are referenced by a snapshot.
- Source digests cover the exact canonical stored bytes.
- The final bundle is not published unless independent verification returns
  PASS.
- Content-addressed publication is idempotent for identical canonical data.
- Failed jobs may leave unreferenced immutable source artifacts; garbage
  collection is intentionally out of scope for this first core release.

## Running a real execution path

```bash
python -m engine.cli examples/demo_job.json \
  --store .frontier-artifacts \
  --output research-execution.json
```

The demo uses synthetic data and is expressly not an external research result.

## Guarantees and non-guarantees

The core guarantees deterministic persistence and structural traceability
within the artifact store's threat model. It does not establish source
publisher identity, truth of content, correctness of inference, scientific
validity, or real-world reproducibility. Those require independent trust,
domain-specific methods, and additional verification layers.
