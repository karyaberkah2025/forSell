# forSell

forSell is a research-orchestration and evidence-provenance system. It connects configured reasoning providers and literature sources to bounded scientific computations, mathematical verification, durable research artifacts, and a traceable knowledge graph.

**forSell is not a foundation model and it does not turn model confidence into scientific proof.** Its job is to make research steps explicit, constrained, reproducible where possible, and reviewable.

## System map

| Component | Purpose | What it does not claim |
|---|---|---|
| Research Core / Lane L | Persists captured sources, claims, evidence links, experiments, limitations, and verified research bundles | Does not establish that a source is authentic or that a claim is true |
| Hypothesis Research Engine | Uses configured model-provider adapters to propose competing, falsifiable hypotheses and registered experiment plans | Models do not execute arbitrary code and model agreement is not evidence |
| Literature adapters | Retrieve bibliographic records and abstracts/metadata from supported services such as Europe PMC, arXiv, and ClinicalTrials.gov | Metadata/abstract retrieval is not a full-text review or independent replication |
| Experiment registry | Runs application-owned methods with validated inputs and bounded resources | Does not represent complete coverage of a scientific discipline |
| Polynomial CEGIS | Synthesizes a candidate polynomial, checks examples, searches for counterexamples, and checks equivalence to a supplied symbolic specification | Does not prove that the specification is a correct model of a real-world phenomenon |
| Lean 4 / Mathlib | Checks generated proofs for a constrained class of polynomial identities over the rationals | Is not a general natural-language theorem prover |
| aSelf Lane P TCB | In production math mode, independently executes exact polynomial normalization in the external attested worker and fails closed if the required evidence is missing | Does not mean every Research Core computation runs inside the TCB |
| BedRock | Provides a separately controlled QEMU guest lifecycle and broker boundary | The guest API currently exposes only the `ping` capability |
| Graph Memory / Obsidian | Persists provenance links and publishes research notes from completed runs | A hash or graph link proves integrity/traceability, not truth |

## Research flow

The provider-backed research path is:

1. Accept a bounded question and declared scope.
2. Optionally acquire literature through configured source adapters.
3. Retrieve relevant prior records from Graph Memory.
4. Ask the configured model provider or ensemble for competing hypotheses, predictions, and falsification conditions.
5. Select only methods registered by forSell; validate their inputs and resource budgets.
6. Execute those methods and persist inputs, plans, observations, receipts, and outputs as content-addressed artifacts.
7. Evaluate results, preserve disagreements and limitations, and apply adversarial critique.
8. Publish a terminal research result with graph provenance and, when configured, an Obsidian note.

A separate Lane L CLI, `python -m engine.cli`, accepts a structured JSON research draft through `InlineDraftProvider`. It is a real persistence/verification path, but it does **not** search the internet or autonomously discover sources. For provider-backed hypothesis research, use `engine.hypothesis_cli` or the asynchronous public API described in [api/README.md](api/README.md).

## Mathematical results and proof boundaries

The current polynomial proof path is deliberately narrow. A candidate generated from examples is compared with the researcher's explicit polynomial specification. Exact normalization and, when available, Lean 4/Mathlib check whether the expressions are identical over `ℚ` (the rational numbers). In production mode, the external aSelf Lane P worker is mandatory; missing TCB execution or attestation prevents theorem acceptance.

This is a proof of symbolic equivalence within the supported polynomial grammar. It is not evidence that a finite dataset establishes a universal empirical law, that the supplied specification matches nature, or that an experiment is free from bias. The currently committed Lean file contains three elementary algebraic theorems; generated Lean proof terms are created during supported polynomial checks rather than stored as a large theorem corpus. See [the Indonesian Lean guide](docs/LEAN_PROOF_WORKFLOW_ID.md).

## Running the main paths

- Structured Lane L draft: see [docs/CORE.md](docs/CORE.md) and the synthetic fixture `examples/demo_job.json`. The fixture is an execution example, not research evidence.
- Provider-backed research and supported provider configuration: see [docs/model-providers-and-cross-domain-research.md](docs/model-providers-and-cross-domain-research.md).
- Public API, authentication, job lifecycle, TCB provisioning, and deployment: see [api/README.md](api/README.md).
- Verification scope and formal proof obligations: see [docs/VERIFICATION.md](docs/VERIFICATION.md) and [docs/FRONTIER_MATHEMATICAL_FOUNDATIONS.md](docs/FRONTIER_MATHEMATICAL_FOUNDATIONS.md).
- Repository change policy: see [docs/WORKFLOW.md](docs/WORKFLOW.md).

Production provider credentials and a configured external aSelf TCB are deployment prerequisites. CI's local mock provider is an integration-test fixture only; it is not used as a production provider implementation.
