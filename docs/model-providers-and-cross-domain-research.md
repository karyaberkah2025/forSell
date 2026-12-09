# forSell: model providers, research workflow and scientific coverage

This document distinguishes executable capabilities from discipline profiles, source adapters and future work. A profile tells the reasoning agent what standards to observe; it does not imply that a full specialist corpus, solver, laboratory or instrument integration exists.

## 1. Reasoning providers: BYOK and local inference

The forSell-owned `HypothesisResearchEngine` is the research orchestrator. It is not a proprietary foundation model. Configure one provider or the optional multi-model ensemble through `FORESELL_REASONING_PROVIDER`.

| Provider | Adapter | Required environment variables |
|---|---|---|
| OpenAI / GPT | Native Responses API | `FORESELL_OPENAI_API_KEY`, `FORESELL_OPENAI_MODEL` |
| Anthropic / Claude | Native Messages API | `FORESELL_ANTHROPIC_API_KEY`, `FORESELL_ANTHROPIC_MODEL` |
| DeepSeek | OpenAI-compatible Chat Completions | `FORESELL_DEEPSEEK_API_KEY`, `FORESELL_DEEPSEEK_MODEL`; optional `FORESELL_DEEPSEEK_BASE_URL` |
| Google Gemini | OpenAI-compatible Chat Completions | `FORESELL_GEMINI_API_KEY`, `FORESELL_GEMINI_MODEL`; optional `FORESELL_GEMINI_BASE_URL` |
| Alibaba Qwen | OpenAI-compatible Chat Completions | `FORESELL_QWEN_API_KEY`, `FORESELL_QWEN_MODEL`, `FORESELL_QWEN_BASE_URL` |
| xAI Grok | OpenAI-compatible Chat Completions | `FORESELL_GROK_API_KEY`, `FORESELL_GROK_MODEL`; optional `FORESELL_GROK_BASE_URL` |
| Local Ollama | OpenAI-compatible Chat Completions | `FORESELL_OLLAMA_MODEL`; optional `FORESELL_OLLAMA_BASE_URL` and `FORESELL_OLLAMA_API_KEY` |

Defaults currently used by the adapter:

- DeepSeek: `https://api.deepseek.com`
- Gemini OpenAI-compatible endpoint: `https://generativelanguage.googleapis.com/v1beta/openai`
- Grok: `https://api.x.ai/v1`
- Qwen deliberately has no default endpoint. Supply the real region- and Workspace-specific Model Studio compatibility URL.
- Ollama defaults to `http://127.0.0.1:11434/v1`; `FORESELL_OLLAMA_MODEL` is required. Its API key is optional; plain HTTP is accepted only for loopback hosts.

The compatibility adapter requests JSON-object output, requires the system instruction to explicitly request JSON, and locally validates the returned object against the task schema. It rejects truncated/non-stop responses and malformed or incorrectly typed JSON. JSON mode is not treated as a guarantee that every field is present or valid. The native GPT and Claude adapters also pass through local schema validation.

Cloud credentials must be passed through a secret manager or protected environment variables. Do not put API keys in research questions, source records, artifacts, logs or Git.

### Multi-model debate

```bash
export FORESELL_REASONING_PROVIDER=ensemble
export FORESELL_ENSEMBLE_PROVIDERS=openai,gemini
# Configure FORESELL_OPENAI_* and FORESELL_GEMINI_* secrets.
python -m engine.hypothesis_cli question.json --artifact-dir ./research-workspace --provider ensemble
```

The default ensemble includes all six configured cloud providers: OpenAI/GPT, Anthropic/Claude, Gemini, DeepSeek, Qwen and Grok. `FORESELL_ENSEMBLE_PROVIDERS` can select a panel of two to seven providers; include `ollama` explicitly to add it as the optional seventh member. The default does not require a local Ollama daemon. The ensemble is fail-closed: if one configured model fails, the stage fails rather than silently shrinking the panel. It merges independently proposed hypotheses, deduplicates identical executable plans, marks conflicting assessments inconclusive, and retains provider labels in rationale/critique records. Model agreement is not scientific evidence or a substitute for independent replication.

## 2. What the research agent does today

For a single provider or configured ensemble, a research run follows this sequence:

1. **Question decomposition and domain routing.** The question and scope are used to identify all matching disciplines, rather than forcing a single-domain label.
2. **Literature acquisition.** Configured indexes are queried. Domain-specific adapters activate for relevant topics. Provider failures are reported separately and do not silently become evidence.
3. **Knowledge retrieval.** Existing GraphMemory records and their provenance neighbors are supplied to the model as bounded context.
4. **Competing hypotheses.** The model proposes falsifiable alternatives with predictions, falsification conditions and references to persisted source records.
5. **Experiment design.** The model can select only method identifiers returned by the application-owned experiment registry. It cannot submit arbitrary Python or shell code.
6. **Execution.** The registered method runs with bounded inputs and resource budgets. The runner stores input, plan, execution receipt, result and observation artifacts, with graph provenance.
7. **Evaluation and adversarial critique.** The model assesses observed outputs, identifies weaknesses and alternative explanations, then may revise or stop the hypothesis set.
8. **Terminal status and persistence.** The run is recorded as completed or failed, with evidence-level labels and links to its source and computation artifacts.

Single-provider mode remains available, including local `ollama`. Set `FORESELL_REASONING_PROVIDER=ensemble` to run the six-cloud-provider panel by default, or set `FORESELL_ENSEMBLE_PROVIDERS=openai,anthropic,gemini,deepseek,qwen,grok,ollama` to opt into all six cloud adapters plus local Ollama through the same staged protocol. Every configured member must succeed; proposals and plans are deterministically merged, assessment disagreement becomes `inconclusive`, and critique entries retain provider attribution. The ensemble does not treat agreement as independent evidence, does not vote a theorem into existence, and does not replace registered computations or formal verification. Provider credentials and model identifiers remain separate environment secrets.

The model proposes and critiques. The registered computation executes. Neither model confidence nor a successful program execution alone establishes empirical truth. The multi-model ensemble is implemented. It preserves provider attribution, deterministic merges and fail-closed behavior; provider agreement remains metadata and is never treated as scientific evidence.

## 3. Cross-domain computational coverage

The following are executable method families currently registered in the experiment runner. Each method is narrow and has an explicit input contract; none represents full disciplinary coverage.

| Field | Current executable coverage | Major extensions still needed |
|---|---|---|
| Mathematics | Exact rational matrix multiplication, determinant, solve, inverse and rank; Decimal high-precision scalar and matrix operations; polynomial derivative/antiderivative; bounded identity certificates; optional Lean 4/Mathlib backend | Broader symbolic algebra, multivariate calculus, optimization, ODE/PDE systems and wider formal theorem proving |
| Statistics | Descriptive statistics, OLS, seeded permutation mean-difference test, Fisher exact 2x2 and basic unadjusted binary-outcome effects | Bayesian inference, GLMs, survival analysis, time series, causal inference, power/sample-size design, robust and multiple-testing procedures |
| Dimensional analysis | Exact rational SI-unit conversion and dimensional consistency across seven base dimensions | Larger unit catalogue, uncertainty propagation, affine units and domain-specific quantities |
| Physics | Ideal-gas law, Newton's second law and scalar ODE RK4 | Electromagnetism, thermodynamics, fluid mechanics, quantum models, validated numerical solvers and uncertainty propagation |
| Chemistry | Exact stoichiometric reaction balancing, molarity and dilution | Molecular structure parsing, kinetics, equilibrium, thermochemistry, spectroscopy and curated reference-data adapters |
| Biology / bioinformatics | Exponential/logistic growth, DNA sequence QC and standard-code CDS translation | Sequence alignment, variant analysis, omics, pathway/network analysis, phylogenetics and ecological population models |
| Computer science | Dijkstra shortest path, topological sort, strongly connected components and bounded program-by-example synthesis | Broader static analysis, compiler validation, distributed-systems models and reproducible benchmark suites |
| Medicine / pharmacy | Literature and clinical-trial registry metadata, PubChem compound identity/properties, Fisher exact and unadjusted binary-outcome effects, exact 2x2 diagnostic sensitivity/specificity/likelihood ratios, bounded one-compartment IV-bolus PK model | Structured trial-result extraction, validated reference datasets, risk-of-bias assessment, confidence intervals, survival models, multi-compartment/oral PK/PD and pharmacovigilance |
| Environment / Earth science | Water-balance calculation | Sensor and geospatial datasets, hydrology/climate models, spatial and temporal statistics, uncertainty and calibration pipelines |
| Astronomy | Domain standards and general literature discovery | Astronomical catalogue/observation adapters, coordinate/time standards, orbital mechanics and independent observation checks |
| Materials science | Domain standards and general literature discovery | Crystal/material structure datasets, phase/property models, processing/characterization workflows and uncertainty |
| Qur'anic studies / hadith / Islamic scholarship | Quran Foundation verse/hadith/tafsir adapters; exact-reference Sunnah.com lookup; a curated scholarly bibliography; attributed scholar-opinion records | Licensed full-text corpora, edition alignment, Arabic text quality assurance, variant/isnad graph and independent verification of cited scholarly editions |

An executable method is not the same thing as a source corpus. For example, a statistics method can compute a result from supplied inputs, but this does not mean forSell has ingested every relevant biomedical dataset. A materials-science domain profile does not mean that crystallography or materials-characterization engines are present.

## 4. Qur'an as a research source

A Qur'anic ayah is an eligible primary textual source for research-question formation and hypothesis generation. The platform should preserve its exact surah:ayah reference and make the textual lineage inspectable.

The following are linked but distinct records:

- the original Arabic ayah and its precise reference;
- a translation, with translator and edition;
- tafsir and linguistic/historical interpretation, attributed to a named work, author and locator;
- the research question and operationalized hypothesis motivated by that source;
- the computational predictions and actual observations;
- any independent physical, biological, medical or other empirical result.

An ayah may motivate a scientific question. Tafsir is interpretive scholarship. A derived scientific mechanism remains a hypothesis until appropriately tested. A computational result is not a wet-lab, clinical or physical experiment. This distinction preserves the ayah as a real research reference without silently changing the evidence class of a downstream empirical claim.

Hadith records retain their collection/reference and available named graders. A hadith grading is not silently converted into an empirical outcome. A user-entered scholarly opinion remains `text_verified=false` and `user_attested_not_independently_verified` until the referenced text, edition and locator have been checked.

The current Islamic catalogue is bibliographic discovery, not a full-text corpus. Hadith retrieval currently uses ayah-linked Quran Foundation endpoints and exact collection-number lookups through Sunnah.com where a valid key is configured. General free-text retrieval over every hadith and all scholarly books is not yet implemented.

## 5. Research workspace publication

The hypothesis CLI and the BedRock research API attach an Obsidian-compatible Markdown vault to the Research Core's existing Graph Memory before starting the provider workflow. By default, notes are written under `<artifact-dir>/obsidian-vault`; deployments may set `FORESELL_OBSIDIAN_VAULT_DIR` or pass `--obsidian-vault` to select an operator-managed vault. The vault and Research Core share the same `GraphMemory` object and SQLite database. Successful runs publish `hypotheses/<run-id>.md`; a supplied polynomial conjecture publishes a separate mathematical research note. The result reports the vault-relative `published_note_path`. Publication errors fail the research run instead of hiding a missing note.

## 6. Execution security boundary

Research API jobs execute the Python Research Core as a bounded child process on the BedRock host, not inside the BedRock QEMU guest. Registered scientific methods use `engine.isolated_worker` Linux subprocesses with resource limits, Landlock write confinement, `no_new_privs` and seccomp; this is host OS isolation, not an aSelf attestation or VM boundary. The polynomial CEGIS path directly calls `engine.lane_p.LanePExecutor` when `FORESELL_REQUIRE_TCB_MATH=1`; it submits the exact-normalization worker to the external aSelf TCB and fails closed if attestation, isolation, termination or cgroup cleanup is missing. This does not route every scientific method through Lane P. Lean/Mathlib remains a separately managed host child process with timeout/output supervision and `kernel_enforced_sandbox=false`; Lean is not inside the guest or aSelf TCB. The guest broker remains `ping` only. A forSell-specific disposable-host acceptance probe now invokes the worker through Lane P; its first CI attempt stopped in generated-script formatting before worker execution, the formatting fix is committed, and a post-fix runtime PASS is still pending.

## 7. Evidence and provenance rules

Keep source and conclusion classes explicit:

- `textual_source`: Qur'anic ayah, hadith text, translation or other primary text.
- `scholarly_interpretation`: tafsir, sharh, juristic position or scholarly reading tied to author, work, edition and locator.
- `bibliographic_metadata`: article metadata, DOI, abstract, catalogue entry or trial registry record.
- `computational_hypothesis`: a proposed, falsifiable model-generated proposition.
- `supported_by_computation` / `contradicted_by_computation`: bounded output of a registered method only.
- `preclinical`, `clinical`, `physical_observation`: require independent empirical sources and protocol/data provenance.

For physical experiments, preserve apparatus, calibration, units, raw measurements, sampling and uncertainty. For biology/chemistry, preserve organism or compound identity, protocol, batch, controls and replicates. For medicine, preserve population, comparator, prespecified outcomes, harms, registration and risk-of-bias assessment. For mathematics, distinguish numerical exploration, exact certificate verification and kernel-checked proof.

GraphMemory preserves relationships and history; content-addressed artifacts preserve exact research inputs and outputs. Production persistence still depends on mounting a durable workspace volume and maintaining off-host backups.

## 8. Verification status

Provider-adapter unit tests use deterministic local HTTP fixtures and captured request openers. They verify request format, credentials headers, local schema validation, truncation rejection, provider-specific environment selection and endpoint policy, including the Ollama-compatible path. This is not a live credential/API smoke test: the repository does not prove that all six cloud accounts or a running local Ollama model have been exercised with live credentials. Real inference requires valid API access, the correct model identifier and actual Qwen region/Workspace endpoint.

No model provider, Qur'an API, Sunnah.com API or empirical instrument should be reported as live-verified until an integration smoke test with real credentials/data has passed.
