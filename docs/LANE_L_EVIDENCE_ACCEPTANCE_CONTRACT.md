> **Scope clarification:** This document concerns the separate Lane L research-core workstream described in repository handover notes. It is **not** the definition, specification, or acceptance contract for FRONTIER M1-M5 or Gates 2L-2R. For the original FRONTIER mathematical/security foundations, see [FRONTIER Mathematical Foundations](FRONTIER_MATHEMATICAL_FOUNDATIONS.md). Do not use this document to reinterpret M1 or the Gate 2L-2R work.

# Lane L Evidence Acceptance Contract

Status: `CONTRACT_DEFINED / IMPLEMENTATION_INCOMPLETE`

This contract governs claims that Lane L has retrieved, interpreted, mathematically
derived, machine-verified, independently reproduced, or published research results.
It does not redefine Lane L. Lane L owns research-domain records, source provenance,
claim/evidence relationships, experiment records, reproducible research artifacts,
and Lane L verification. It does not own Lane P execution attestation or BedRock
runtime isolation.

## 1. Acceptance rule

A mathematical artifact may be labelled `PROVEN` only when all applicable gates
L1-L6 below have immutable evidence bound to the exact source and artifact bytes.
Missing, ambiguous, unavailable, or non-reproducible evidence yields
`INCOMPLETE`, never `PASS`.

The existing Lane L verifier's `PASS` is strictly a structural/integrity verdict.
It is not a synonym for `PROVEN`, source authenticity, inference validity, or
scientific correctness.

Allowed result classes:

- `RETRIEVAL_FAILED`: the requested source could not be fetched; no substitute
  source or memory reconstruction may be used.
- `INCOMPLETE`: one or more required evidence fields or gates are missing.
- `STRUCTURAL_PASS`: existing Lane L structural and content-address checks pass.
- `NUMERIC_SANITY`: numerical spot checks completed; this is not a proof.
- `PROVEN`: every required proof gate passed, with no unresolved holes.
- `RETRACTED`: a previously published claim was invalidated; preserve its
  history and link the retraction to the original artifact.

## 2. Gates

### L1 — Retrieval evidence

Required per retrieved source:

- canonical URL or repository identity and immutable object locator;
- DOI/arXiv identifier and explicit version, or repository commit and file path;
- retrieval timestamp in UTC;
- HTTP status and response headers when obtained over HTTP;
- exact response byte count and SHA-256 over the raw response bytes;
- TLS peer/certificate identity when the retrieval transport exposes it;
- fetch tool/client name and version, request identifier, and raw fetch log;
- immutable storage artifact identifier.

A connector response that does not expose raw bytes, response headers, TLS peer
identity, or transport logs must record those fields as `UNAVAILABLE`; it must
not manufacture them from a rendered page, extracted text, or a citation URL.
A source that was not fetched in this execution cannot satisfy L1.

Fetch failure is terminal for that source attempt: emit `RETRIEVAL_FAILED`.
Do not replace it with model memory, a paraphrase, another version, or an
unrelated source.

### L2 — Source provenance

Bind publisher/repository identity → exact version/commit → retrieved bytes →
stored artifact → every derived representation.

For papers, retain the original PDF or publisher-native bytes and record DOI or
arXiv ID, version, publisher, authors, license, retrieval time, byte count,
SHA-256, and storage artifact ID.

For code, record repository, commit SHA, path, Git blob SHA, raw-byte SHA-256,
byte count, and storage artifact ID.

PDF extraction, OCR, HTML-to-text conversion, and normalized source text are
separate derived artifacts. Each must record its input artifact hash, tool and
version, output hash, and byte count. The original source remains authoritative.
Key equations and symbol-heavy passages require visual comparison against the
original rendering.

### L3 — Mathematical correspondence

For every proposed definition, lemma, theorem, algorithm, or derived formula,
provide a correspondence table covering:

- every source symbol and its type/domain;
- every definition and notation convention;
- every assumption and precondition;
- every quantifier, bound, strict/non-strict inequality, and side condition;
- every derivation step and the source premises used;
- every additional assumption introduced by the derivation;
- every source condition weakened, strengthened, or omitted.

The mapping must be total: no unexplained symbol, premise, assumption, or
inference step is allowed. Additional assumptions must be explicit and must
not be presented as source-equivalent conclusions.

If the exact source is unavailable, L3 is `INCOMPLETE`; synthesis is prohibited.

### L4 — Machine verification

Every machine-check claim must bind:

- proof assistant, CAS, or SMT solver name and exact version;
- exact input artifact SHA-256 and byte count;
- complete command line and execution environment identity;
- exit code, raw stdout, and raw stderr;
- result classification (`sat`, `unsat`, `unknown`, timeout, error, or
  proof-check success);
- count and locations of proof holes and unchecked assumptions.

For Lean/Coq-style proof sources, count and report `sorry`, `admit`,
`Admitted`, and equivalent escape hatches, including transitive imported
proof dependencies where tooling permits. Any unresolved hole makes the
artifact `INCOMPLETE`. SMT `unknown`, timeout, or solver error is never
interpreted as `unsat`. Numerical checks are recorded only as
`NUMERIC_SANITY`.

### L5 — Independent reproduction

A verifier that did not produce the artifact must obtain the exact source and
artifact inputs independently, verify their hashes, and rerun the checker in a
separate clean environment. Record verifier identity, environment/tool versions,
input hashes, command, exit code, and raw output.

A verifier that receives only the producer's summary, rendered report, or
claimed result is not independent. If independent retrieval is unavailable,
report `INDEPENDENCE_LIMITED`; do not promote the artifact to `PROVEN`.

### L6 — Publication integrity

Maintain a claim-to-evidence matrix. Every published numerical or logical claim
must point to immutable raw artifacts and the gate results supporting it.
Record prior-art search scope and date, explicit limitations, unresolved
assumptions, and all retractions. A claim without supporting artifacts must be
withdrawn or labelled `INCOMPLETE`; retraction history must remain visible.

## 3. Required evidence record

Each gate result must be machine-readable and immutable, with at least:

```json
{
  "schema": "FRONTIER-LANE-L-EVIDENCE-1",
  "gate": "L1",
  "status": "INCOMPLETE",
  "subject_artifact_sha256": null,
  "source_locator": null,
  "input_sha256": null,
  "output_sha256": null,
  "byte_count": null,
  "tool": null,
  "tool_version": null,
  "environment": null,
  "command": null,
  "exit_code": null,
  "stdout_artifact_id": null,
  "stderr_artifact_id": null,
  "limitations": ["required evidence not yet collected"]
}
```

Null or unavailable fields are explicit gaps, not implied success. Raw logs and
large byte payloads belong in the content-addressed artifact store; the record
contains their immutable artifact identifiers and hashes.

## 4. Existing implementation boundary (do not overclaim)

The current `ResearchIntelligenceCore` accepts a `ResearchProvider` draft,
persists source material, constructs an evidence graph, verifies structural
references, and publishes a canonical bundle. The current CLI uses
`InlineDraftProvider`, which loads supplied JSON and performs no retrieval.
The source model currently records URI, media type, capture time, and content;
it does not itself prove publisher identity, HTTP response metadata, TLS peer
identity, or raw network retrieval.

The current verifier checks graph/reference integrity and, when supplied, the
stored source artifact digest. Its `PASS` means structural checks passed only.
It does not verify mathematical correspondence, proof-assistant output, proof
holes, independent clean-room reproduction, or publication prior art.

Accordingly, absent separate gate artifacts:

| Gate | Current status |
|---|---|
| L1 retrieval | `NOT_IMPLEMENTED` |
| L2 full provenance | `PARTIAL` — URI/capture metadata and stored content digest only |
| L3 mathematical correspondence | `NOT_IMPLEMENTED` |
| L4 symbolic verification | `NOT_IMPLEMENTED` |
| L5 independent reproduction | `NOT_IMPLEMENTED` for mathematical artifacts |
| L6 publication traceability | `NOT_IMPLEMENTED` |

These statuses are not test results. They describe the reviewed implementation
boundary and must be revised only with committed, reproducible evidence.

## 5. Source recovery rule

The Lane L implementation in this repository is not evidence that an earlier
canonical mathematical synthesis engine exists. The inspected aSelf seed commit
`db1d491ac5425f473a8c7aeb064d245f289e950a` contains the pinned source lineage
recorded in the integration manifest; the available manifest and current
implementation explicitly state that the canonical mathematical synthesis /
atom executable or source harness was not found.

Do not infer the missing algorithm from names, test labels, prior summaries,
or model memory. Recover an exact source object first, record its immutable
locator and hashes, and only then open L3-L6.

## 6. Change control

Any change to this contract requires review of the corresponding implementation,
adversarial tests for fail-closed behavior, and an explicit update to the gate
status table. Documentation alone never upgrades a gate to passed.
