"""Iterative, falsifiable hypothesis research orchestration.

This module is the control system around a real model/provider implementation:
it requires typed hypotheses, operational predictions, bounded registered
experiments, held-out/independent evaluation, adversarial critique, explicit
revision and append-only provenance. It does not invent a model or fabricate
sources. A configured reasoning provider must implement the protocol.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import math
from typing import Any, Protocol

from engine.artifact_store import canonicalize_to_bytes
from engine.core import ResearchIntelligenceCore
from engine.experiment_runner import (
    ArtifactReference,
    ExperimentRequest,
    encode_experiment_result,
)


class HypothesisResearchError(RuntimeError):
    """A research-agent contract, provider, or provenance failure."""


@dataclass(frozen=True, slots=True)
class HypothesisResearchRequest:
    question: str
    scope: str
    author: str = "forSell Research Core"
    created_at: str = ""
    polynomial_conjecture: Any = None
    domain_context: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        for name in ("question", "scope", "author"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or len(value) > 16_384:
                raise ValueError(f"{name} must be a non-empty string of at most 16384 characters")
        if self.created_at:
            if type(self.created_at) is not str or len(self.created_at) > 64:
                raise ValueError("created_at must be an ISO-8601 timestamp string")
        else:
            object.__setattr__(self, "created_at", datetime.now(timezone.utc).isoformat())
        if self.domain_context is not None:
            if (
                type(self.domain_context) is not dict
                or self.domain_context.get("schema") != "FORESELL-RESEARCH-DOMAIN-PROFILES-1"
            ):
                raise ValueError("domain_context must be a research-domain profile object")
            encoded_domain_context = canonicalize_to_bytes(self.domain_context)
            if len(encoded_domain_context) > 32_768:
                raise ValueError("domain_context exceeds the 32 KiB limit")
        if self.polynomial_conjecture is not None:
            from engine.polynomial_research import (
                PolynomialConjectureRequest,
                parse_polynomial_conjecture_request,
            )
            if not isinstance(self.polynomial_conjecture, PolynomialConjectureRequest):
                object.__setattr__(
                    self, "polynomial_conjecture",
                    parse_polynomial_conjecture_request(self.polynomial_conjecture),
                )


@dataclass(frozen=True, slots=True)
class HypothesisDraft:
    title: str
    statement: str
    rationale: str
    predictions: tuple[str, ...]
    falsification_conditions: tuple[str, ...]
    source_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("title", "statement", "rationale"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or len(value) > 16_384:
                raise ValueError(f"hypothesis {name} must be a non-empty bounded string")
        for name in ("predictions", "falsification_conditions"):
            values = getattr(self, name)
            if (type(values) is not tuple or not values
                    or len(values) > 32
                    or any(type(item) is not str or not item.strip() or len(item) > 4_096
                           for item in values)):
                raise ValueError(f"hypothesis {name} must contain 1 to 32 non-empty strings")
        if (type(self.source_ids) is not tuple or len(self.source_ids) > 64
                or any(type(item) is not str or len(item) != 64
                       or any(char not in "0123456789abcdef" for char in item)
                       for item in self.source_ids)
                or len(set(self.source_ids)) != len(self.source_ids)):
            raise ValueError("hypothesis source_ids must be unique SHA-256 identifiers")


@dataclass(frozen=True, slots=True)
class ExperimentPlan:
    name: str
    method: str
    input_payload: dict[str, Any]
    parameters: dict[str, Any]
    hypothesis_ids: tuple[str, ...]
    seed: int | None = None
    rationale: str = ""

    def __post_init__(self) -> None:
        for name in ("name", "method"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or len(value) > 512:
                raise ValueError(f"experiment plan {name} must be a non-empty string")
        if type(self.input_payload) is not dict or type(self.parameters) is not dict:
            raise ValueError("experiment plan input_payload and parameters must be objects")
        if (type(self.hypothesis_ids) is not tuple or not self.hypothesis_ids
                or len(self.hypothesis_ids) > 32
                or len(set(self.hypothesis_ids)) != len(self.hypothesis_ids)
                or any(type(item) is not str or len(item) != 64
                       or any(char not in "0123456789abcdef" for char in item)
                       for item in self.hypothesis_ids)):
            raise ValueError(
                "hypothesis_ids must contain one or more unique SHA-256 hypothesis identifiers"
            )
        if self.seed is not None and (type(self.seed) is not int or not 0 <= self.seed < 2**63):
            raise ValueError("seed must be an integer in [0, 2^63) or None")
        if type(self.rationale) is not str or len(self.rationale) > 4_096:
            raise ValueError("experiment rationale must be a string of at most 4096 characters")
        canonicalize_to_bytes(self.input_payload)
        canonicalize_to_bytes(self.parameters)


@dataclass(frozen=True, slots=True)
class HypothesisAssessment:
    hypothesis_id: str
    status: str
    rationale: str
    confidence: float
    observation_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.hypothesis_id) is not str or len(self.hypothesis_id) != 64:
            raise ValueError("assessment hypothesis_id must be a SHA-256 identifier")
        if self.status not in {
            "supported_by_computation",
            "contradicted_by_computation",
            "inconclusive",
            "not_testable",
        }:
            raise ValueError("unsupported computational hypothesis assessment status")
        if type(self.rationale) is not str or not self.rationale.strip() or len(self.rationale) > 16_384:
            raise ValueError("assessment rationale must be non-empty and bounded")
        if type(self.confidence) not in (int, float) or not math.isfinite(float(self.confidence)):
            raise ValueError("assessment confidence must be finite")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("assessment confidence must be in [0, 1]")
        if (type(self.observation_ids) is not tuple
                or len(self.observation_ids) > 128
                or len(set(self.observation_ids)) != len(self.observation_ids)
                or any(
                    type(item) is not str or len(item) != 64
                    or any(char not in "0123456789abcdef" for char in item)
                    for item in self.observation_ids
                )):
            raise ValueError(
                "observation_ids must contain at most 128 unique SHA-256 identifiers"
            )


@dataclass(frozen=True, slots=True)
class HypothesisCritique:
    hypothesis_id: str
    weaknesses: tuple[str, ...]
    alternative_explanations: tuple[str, ...]
    discriminating_tests: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.hypothesis_id) is not str or len(self.hypothesis_id) != 64:
            raise ValueError("critique hypothesis_id must be a SHA-256 identifier")
        for name in ("weaknesses", "alternative_explanations", "discriminating_tests"):
            values = getattr(self, name)
            if type(values) is not tuple or len(values) > 32:
                raise ValueError(f"critique {name} must be a tuple with at most 32 entries")
            if any(type(item) is not str or not item.strip() or len(item) > 4_096 for item in values):
                raise ValueError(f"critique {name} entries must be non-empty bounded strings")


class HypothesisResearchProvider(Protocol):
    """Structured adapter boundary for an actual LLM/reasoning system."""

    def propose_hypotheses(
        self, request: HypothesisResearchRequest, knowledge_context: tuple[dict[str, Any], ...]
    ) -> tuple[HypothesisDraft, ...]:
        """Return competing, falsifiable initial hypotheses."""
        ...

    def design_experiments(
        self,
        request: HypothesisResearchRequest,
        hypotheses: tuple[dict[str, Any], ...],
        observations: tuple[dict[str, Any], ...],
        available_methods: tuple[str, ...],
        iteration: int,
    ) -> tuple[ExperimentPlan, ...]:
        """Propose bounded experiments using only available method identifiers."""
        ...

    def evaluate_results(
        self,
        request: HypothesisResearchRequest,
        hypotheses: tuple[dict[str, Any], ...],
        observations: tuple[dict[str, Any], ...],
        iteration: int,
    ) -> tuple[HypothesisAssessment, ...]:
        """Assess every active hypothesis against actual execution outputs."""
        ...

    def adversarial_critique(
        self,
        request: HypothesisResearchRequest,
        hypotheses: tuple[dict[str, Any], ...],
        observations: tuple[dict[str, Any], ...],
        assessments: tuple[HypothesisAssessment, ...],
        iteration: int,
    ) -> tuple[HypothesisCritique, ...]:
        """Look for confounders, weak assumptions, and discriminating tests."""
        ...

    def revise_hypotheses(
        self,
        request: HypothesisResearchRequest,
        hypotheses: tuple[dict[str, Any], ...],
        assessments: tuple[HypothesisAssessment, ...],
        critiques: tuple[HypothesisCritique, ...],
        observations: tuple[dict[str, Any], ...],
        iteration: int,
    ) -> tuple[HypothesisDraft, ...]:
        """Return genuinely new/refined hypotheses, or an empty tuple to stop."""
        ...


@dataclass(frozen=True, slots=True)
class HypothesisResearchResult:
    run_id: str
    artifact_id: str
    hypothesis_ids: tuple[str, ...]
    iteration_count: int
    observation_count: int
    assessments: tuple[HypothesisAssessment, ...]
    critiques: tuple[HypothesisCritique, ...]
    termination_reason: str
    evidence_level: str = "computational"
    empirical_validation: str = "not_performed"
    published_note_path: str | None = None
    provider_metadata: dict[str, Any] | None = None
    domain_context: dict[str, Any] | None = None
    available_methods: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1",
            "run_id": self.run_id,
            "artifact_id": self.artifact_id,
            "hypothesis_ids": list(self.hypothesis_ids),
            "iteration_count": self.iteration_count,
            "observation_count": self.observation_count,
            "assessments": [
                {
                    "hypothesis_id": item.hypothesis_id,
                    "status": item.status,
                    "rationale": item.rationale,
                    "confidence": item.confidence,
                    "observation_ids": list(item.observation_ids),
                }
                for item in self.assessments
            ],
            "critiques": [
                {
                    "hypothesis_id": item.hypothesis_id,
                    "weaknesses": list(item.weaknesses),
                    "alternative_explanations": list(item.alternative_explanations),
                    "discriminating_tests": list(item.discriminating_tests),
                }
                for item in self.critiques
            ],
            "termination_reason": self.termination_reason,
            "evidence_level": self.evidence_level,
            "empirical_validation": self.empirical_validation,
            "published_note_path": self.published_note_path,
            "provider_metadata": self.provider_metadata or {},
            "domain_context": self.domain_context or {},
            "available_methods": list(self.available_methods),
        }


def _provider_metadata(provider: Any) -> dict[str, Any]:
    """Capture bounded, non-secret model identity for immutable research provenance."""
    describe = getattr(provider, "metadata", None)
    if not callable(describe):
        return {
            "mode": "custom",
            "provider_type": type(provider).__name__,
            "identity_status": "not_reported_by_provider",
        }
    metadata = describe()
    if type(metadata) is not dict:
        raise HypothesisResearchError("provider metadata() must return an exact dict")
    forbidden = {"api_key", "token", "secret", "authorization", "credential"}
    if any(any(part in str(key).casefold() for part in forbidden) for key in metadata):
        raise HypothesisResearchError("provider metadata must not contain credential fields")
    try:
        encoded = canonicalize_to_bytes(metadata)
    except (TypeError, ValueError, RecursionError) as exc:
        raise HypothesisResearchError("provider metadata is not canonical JSON") from exc
    if len(encoded) > 4096:
        raise HypothesisResearchError("provider metadata exceeds the 4 KiB provenance limit")
    return metadata


def _digest(domain: bytes, payload: Any) -> str:
    return hashlib.sha256(domain + b"\0" + canonicalize_to_bytes(payload)).hexdigest()


def _hypothesis_record(draft: HypothesisDraft) -> dict[str, Any]:
    return {
        "title": draft.title,
        "statement": draft.statement,
        "rationale": draft.rationale,
        "predictions": list(draft.predictions),
        "falsification_conditions": list(draft.falsification_conditions),
        "source_ids": list(draft.source_ids),
    }


class HypothesisResearchEngine:
    """Run multi-iteration hypothesis tests through Research Core's isolated runner."""

    def __init__(
        self,
        core: ResearchIntelligenceCore,
        *,
        max_experiments_per_iteration: int = 32,
        max_total_observations: int = 128,
        max_payload_bytes: int = 1_000_000,
        literature_acquirer=None,
    ):
        if not isinstance(core, ResearchIntelligenceCore):
            raise TypeError("core must be a ResearchIntelligenceCore")
        if type(max_experiments_per_iteration) is not int or not 1 <= max_experiments_per_iteration <= 32:
            raise ValueError("max_experiments_per_iteration must be in [1, 32]")
        if type(max_total_observations) is not int or not 1 <= max_total_observations <= 128:
            raise ValueError("max_total_observations must be in [1, 128]")
        if type(max_payload_bytes) is not int or not 1_024 <= max_payload_bytes <= 8 * 1024 * 1024:
            raise ValueError("max_payload_bytes must be in [1024, 8 MiB]")
        self._core = core
        self.max_experiments_per_iteration = max_experiments_per_iteration
        self.max_total_observations = max_total_observations
        self.max_payload_bytes = max_payload_bytes
        if literature_acquirer is not None and not callable(getattr(literature_acquirer, "acquire", None)):
            raise TypeError("literature_acquirer must implement acquire()")
        self._literature_acquirer = literature_acquirer

    def run(
        self,
        request: HypothesisResearchRequest,
        provider: HypothesisResearchProvider,
        *,
        max_iterations: int = 3,
    ) -> HypothesisResearchResult:
        if not isinstance(request, HypothesisResearchRequest):
            raise TypeError("request must be a HypothesisResearchRequest")
        if type(max_iterations) is not int or not 1 <= max_iterations <= 8:
            raise ValueError("max_iterations must be in [1, 8]")
        for method_name in (
            "propose_hypotheses", "design_experiments", "evaluate_results",
            "adversarial_critique", "revise_hypotheses",
        ):
            if not callable(getattr(provider, method_name, None)):
                raise TypeError("provider is missing required method: " + method_name)

        provider_metadata = _provider_metadata(provider)
        from engine.research_domains import research_domain_context

        domain_context = research_domain_context(request.question, request.scope)
        store = self._core.artifact_store
        memory = self._core.graph_memory
        available_methods = self._core.experiment_methods()
        available_method_set = set(available_methods)
        for domain in domain_context["domains"]:
            method_ids = domain.get("method_ids", [])
            domain["executable_methods"] = [item for item in method_ids if item in available_method_set]
            domain["unavailable_methods"] = [item for item in method_ids if item not in available_method_set]
        provider_request = replace(request, domain_context=domain_context)
        literature_report = None
        if self._literature_acquirer is not None:
            try:
                literature_report = self._literature_acquirer.acquire(
                    request.question, artifact_store=store, graph_memory=memory,
                    scope=request.scope,
                )
            except Exception as exc:
                # Literature acquisition is best-effort: provider and computation failures
                # remain explicit, while source-index outages do not erase existing knowledge.
                literature_report = {
                    "schema": "FORESELL-LITERATURE-ACQUISITION-ERROR-1",
                    "query": request.question,
                    "source_count": 0,
                    "errors": [{
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:1_000],
                    }],
                }
        context = self._core.retrieve_knowledge_context(
            request.question + " " + request.scope, limit=20, max_depth=1,
        )
        run_id = _digest(b"FORESELL-HYPOTHESIS-RUN-1", {
            "question": request.question,
            "scope": request.scope,
            "created_at": request.created_at,
            "provider_metadata": provider_metadata,
            "domain_context": domain_context,
            "polynomial_conjecture": (
                request.polynomial_conjecture.to_payload()
                if request.polynomial_conjecture is not None else None
            ),
            "nonce": datetime.now(timezone.utc).isoformat(),
        })

        run_node_id = "research-run:" + run_id
        prior_knowledge_refs = [
            {
                "node_id": item["node_id"],
                "version": item["version"],
                "node_type": item["node_type"],
            }
            for item in context
        ]
        with memory.transaction():
            memory.append_node(run_node_id, "hypothesis_research_run", {
                "run_id": run_id,
                "question": request.question,
                "scope": request.scope,
                "domain_context": domain_context,
                "available_methods": list(available_methods),
                "provider_metadata": provider_metadata,
                "created_at": request.created_at,
                "status": "running",
                "evidence_level": "computational",
                "prior_knowledge_refs": prior_knowledge_refs,
            })
            for reference in prior_knowledge_refs:
                self._append_edge(
                    memory, run_id, "USES_PRIOR_KNOWLEDGE",
                    run_node_id, reference["node_id"],
                    properties={
                        "context_version": reference["version"],
                        "context_node_type": reference["node_type"],
                    },
                )

        # Ensure each persisted run reaches a terminal state, including initial provider failures.
        observations: list[dict[str, Any]] = []
        iteration_count = 0
        try:
            try:
                current_drafts = self._validate_hypotheses(
                    provider.propose_hypotheses(provider_request, context)
                )
            except Exception as exc:
                raise HypothesisResearchError(
                    "initial hypothesis proposal failed: "
                    + type(exc).__name__ + ": " + str(exc)[:1000]
                ) from exc
            if not current_drafts:
                raise HypothesisResearchError("provider returned no falsifiable hypotheses")
            self._validate_hypothesis_sources(current_drafts)
            hypotheses: dict[str, dict[str, Any]] = {}
            for draft in current_drafts:
                record = _hypothesis_record(draft)
                hypothesis_id = _digest(b"FORESELL-HYPOTHESIS-1", {
                    "question": request.question,
                    "statement": draft.statement,
                })
                hypotheses[hypothesis_id] = record
                with memory.transaction():
                    memory.append_node(hypothesis_id, "research_hypothesis", {
                        **record, "run_id": run_id, "revision": 1,
                        "evidence_level": "computational_hypothesis",
                    })
                    self._append_edge(
                        memory, run_id, "RESEARCHES_HYPOTHESIS",
                        "research-run:" + run_id, hypothesis_id,
                    )
                    for source_id in draft.source_ids:
                        self._append_edge(
                            memory, run_id, "CITES_SOURCE_RECORD",
                            hypothesis_id, source_id,
                        )
            observations: list[dict[str, Any]] = []
            final_assessments: tuple[HypothesisAssessment, ...] = ()
            final_critiques: tuple[HypothesisCritique, ...] = ()
            termination_reason = "iteration_budget_exhausted"
            iteration_count = 0

            for iteration in range(1, max_iterations + 1):
                iteration_count = iteration
                active = self._provider_hypotheses(hypotheses)
                try:
                    plans = self._validate_plans(
                        provider.design_experiments(
                            provider_request, active, tuple(observations), available_methods, iteration,
                        ),
                        hypothesis_ids=set(hypotheses),
                        available_methods=set(available_methods),
                    )
                except Exception as exc:
                    raise HypothesisResearchError(
                        f"experiment design failed at iteration {iteration}: "
                        + type(exc).__name__ + ": " + str(exc)[:1000]
                    ) from exc
                if not plans:
                    termination_reason = "provider_found_no_executable_experiment_plan"
                    break
                if len(observations) + len(plans) > self.max_total_observations:
                    raise HypothesisResearchError("total experiment observation budget would be exceeded")

                iteration_observations: list[dict[str, Any]] = []
                for plan_index, plan in enumerate(plans):
                    payload_bytes = canonicalize_to_bytes(plan.input_payload)
                    if len(payload_bytes) > self.max_payload_bytes:
                        raise HypothesisResearchError("experiment input exceeds the configured payload budget")
                    input_artifact_id = store.put("experiment.input", payload_bytes)
                    plan_record = {
                        "schema": "FORESELL-HYPOTHESIS-EXPERIMENT-PLAN-1",
                        "run_id": run_id,
                        "iteration": iteration,
                        "plan_index": plan_index,
                        "name": plan.name,
                        "method": plan.method,
                        "input_artifact_id": input_artifact_id,
                        "parameters": plan.parameters,
                        "hypothesis_ids": list(plan.hypothesis_ids),
                        "seed": plan.seed,
                        "rationale": plan.rationale,
                    }
                    plan_artifact_id = store.put(
                        "research.experiment_plan", canonicalize_to_bytes(plan_record)
                    )
                    plan_node_id = "research-plan:" + plan_artifact_id
                    with memory.transaction():
                        memory.append_node(plan_node_id, "research_experiment_plan", plan_record)
                        self._append_edge(
                            memory, run_id, "CONTAINS_PLAN", "research-run:" + run_id, plan_node_id,
                        )
                        for hypothesis_id in plan.hypothesis_ids:
                            self._append_edge(
                                memory, run_id, "TESTS_HYPOTHESIS", plan_node_id, hypothesis_id,
                            )

                    execution = self._core.run_experiment(ExperimentRequest(
                        name=plan.name,
                        method=plan.method,
                        inputs=(ArtifactReference("experiment.input", input_artifact_id),),
                        parameters=plan.parameters,
                        seed=plan.seed,
                    ))
                    if not execution.graph_persisted:
                        raise HypothesisResearchError(
                            "experiment ran but Graph Memory provenance was not committed: "
                            + str(execution.graph_error)
                        )
                    receipt = store.get("experiment.execution", execution.execution_artifact_id)
                    observation_id = _digest(b"FORESELL-HYPOTHESIS-OBSERVATION-1", {
                        "execution_id": receipt["execution_id"],
                        "run_id": run_id,
                    })
                    observation = {
                        "observation_id": observation_id,
                        "run_id": run_id,
                        "iteration": iteration,
                        "plan_artifact_id": plan_artifact_id,
                        "experiment_id": receipt["experiment_id"],
                        "execution_artifact_id": execution.execution_artifact_id,
                        "result_artifact_id": execution.result_artifact_id,
                        "method": plan.method,
                        "status": execution.status,
                        "result": encode_experiment_result(execution.result),
                        "error": execution.error,
                        "hypothesis_ids": list(plan.hypothesis_ids),
                        "worker_isolation": receipt["worker_isolation"],
                    }
                    observation_artifact_id = store.put(
                        "research.hypothesis_observation", canonicalize_to_bytes(observation)
                    )
                    observation_node_id = "research-observation:" + observation_artifact_id
                    with memory.transaction():
                        memory.append_node(
                            observation_node_id, "research_hypothesis_observation", observation
                        )
                        self._append_edge(
                            memory, run_id, "OBSERVES_EXPERIMENT",
                            observation_node_id, receipt["experiment_id"],
                        )
                        self._append_edge(
                            memory, run_id, "FROM_PLAN", observation_node_id, plan_node_id,
                        )
                        for hypothesis_id in plan.hypothesis_ids:
                            self._append_edge(
                                memory, run_id, "OBSERVES_HYPOTHESIS",
                                observation_node_id, hypothesis_id,
                            )
                    iteration_observations.append(observation)
                    observations.append(observation)

                active = self._provider_hypotheses(hypotheses)
                try:
                    observation_index = {
                        item["observation_id"]: item for item in observations
                    }
                    final_assessments = self._validate_assessments(
                        provider.evaluate_results(
                            provider_request, active, tuple(observations), iteration,
                        ),
                        set(hypotheses),
                        observation_index,
                    )
                    final_critiques = self._validate_critiques(
                        provider.adversarial_critique(
                            provider_request, active, tuple(observations),
                            final_assessments, iteration,
                        ),
                        set(hypotheses),
                    )
                except Exception as exc:
                    raise HypothesisResearchError(
                        f"evaluation or adversarial critique failed at iteration {iteration}: "
                        + type(exc).__name__ + ": " + str(exc)[:1000]
                    ) from exc
                iteration_record = {
                    "schema": "FORESELL-HYPOTHESIS-ITERATION-1",
                    "run_id": run_id,
                    "iteration": iteration,
                    "hypothesis_ids": sorted(hypotheses),
                    "observation_ids": [
                        item["observation_id"] for item in iteration_observations
                    ],
                    "assessments": [self._assessment_dict(item) for item in final_assessments],
                    "critiques": [self._critique_dict(item) for item in final_critiques],
                    "evidence_level": "computational",
                }
                iteration_artifact_id = store.put(
                    "research.hypothesis_iteration", canonicalize_to_bytes(iteration_record)
                )
                iteration_node_id = "research-iteration:" + iteration_artifact_id
                with memory.transaction():
                    memory.append_node(
                        iteration_node_id, "research_hypothesis_iteration", iteration_record
                    )
                    self._append_edge(
                        memory, run_id, "HAS_ITERATION", "research-run:" + run_id, iteration_node_id,
                    )
                    for assessment in final_assessments:
                        assessment_payload = self._assessment_dict(assessment)
                        assessment_node_id = "research-assessment:" + _digest(
                            b"FORESELL-HYPOTHESIS-ASSESSMENT-1",
                            {"run_id": run_id, "iteration": iteration, **assessment_payload},
                        )
                        memory.append_node(
                            assessment_node_id, "research_hypothesis_assessment",
                            {**assessment_payload, "run_id": run_id, "iteration": iteration},
                        )
                        self._append_edge(
                            memory, run_id, "ASSESSES_HYPOTHESIS",
                            assessment_node_id, assessment.hypothesis_id,
                        )
                        self._append_edge(
                            memory, run_id, "RECORDED_IN_ITERATION",
                            assessment_node_id, iteration_node_id,
                        )
                    for critique in final_critiques:
                        critique_payload = self._critique_dict(critique)
                        critique_node_id = "research-critique:" + _digest(
                            b"FORESELL-HYPOTHESIS-CRITIQUE-1",
                            {"run_id": run_id, "iteration": iteration, **critique_payload},
                        )
                        memory.append_node(
                            critique_node_id, "research_hypothesis_critique",
                            {**critique_payload, "run_id": run_id, "iteration": iteration},
                        )
                        self._append_edge(
                            memory, run_id, "CRITIQUES_HYPOTHESIS",
                            critique_node_id, critique.hypothesis_id,
                        )
                        self._append_edge(
                            memory, run_id, "RECORDED_IN_ITERATION",
                            critique_node_id, iteration_node_id,
                        )

                if iteration >= max_iterations:
                    termination_reason = "iteration_budget_exhausted"
                    break
                try:
                    revised = self._validate_hypotheses(
                        provider.revise_hypotheses(
                            provider_request, active, final_assessments, final_critiques,
                            tuple(observations), iteration,
                        )
                    )
                except Exception as exc:
                    raise HypothesisResearchError(
                        f"hypothesis revision failed at iteration {iteration}: "
                        + type(exc).__name__ + ": " + str(exc)[:1000]
                    ) from exc
                new_items = []
                for draft in revised:
                    hypothesis_id = _digest(b"FORESELL-HYPOTHESIS-1", {
                        "question": request.question,
                        "statement": draft.statement,
                    })
                    if hypothesis_id not in hypotheses:
                        new_items.append((hypothesis_id, draft))
                if not new_items:
                    termination_reason = "no_new_falsifiable_hypotheses"
                    break
                if new_items:
                    self._validate_hypothesis_sources(tuple(item[1] for item in new_items))
                for hypothesis_id, draft in new_items:
                    record = _hypothesis_record(draft)
                    hypotheses[hypothesis_id] = record
                    with memory.transaction():
                        memory.append_node(hypothesis_id, "research_hypothesis", {
                            **record, "run_id": run_id,
                            "revision": iteration + 1,
                            "evidence_level": "computational_hypothesis",
                        })
                        self._append_edge(
                            memory, run_id, "REVISES_HYPOTHESIS",
                            "research-run:" + run_id, hypothesis_id,
                        )
                        for source_id in draft.source_ids:
                            self._append_edge(
                                memory, run_id, "CITES_SOURCE_RECORD",
                                hypothesis_id, source_id,
                            )

            summary = {
                "schema": "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1",
                "run_id": run_id,
                "question": request.question,
                "scope": request.scope,
                "domain_context": domain_context,
                "available_methods": list(available_methods),
                "prior_knowledge_refs": prior_knowledge_refs,
                "provider_metadata": provider_metadata,
                "author": request.author,
                "created_at": request.created_at,
                "hypotheses": [
                    {"hypothesis_id": item_id, **record}
                    for item_id, record in sorted(hypotheses.items())
                ],
                "observations": observations,
                "observation_count": len(observations),
                "literature_acquisition": (
                    literature_report.to_dict()
                    if hasattr(literature_report, "to_dict")
                    else literature_report
                ),
                "assessment_count": len(final_assessments),
                "critique_count": len(final_critiques),
                "assessments": [self._assessment_dict(item) for item in final_assessments],
                "critiques": [self._critique_dict(item) for item in final_critiques],
                "iteration_count": iteration_count,
                "termination_reason": termination_reason,
                "evidence_level": "computational",
                "empirical_validation": "not_performed",
                "limitations": [
                    "LLM/provider assessments are not formal proofs.",
                    "Computational runs are not wet-lab, clinical, or physical experiments.",
                    "Numerical model assumptions and input-data quality require domain review.",
                    "A result is limited to the registered method grammar, parameters and resource budgets.",
                ],
            }
            artifact_id = store.put("research.agent_run", canonicalize_to_bytes(summary))
            with memory.transaction():
                memory.append_node(run_node_id, "hypothesis_research_run", {
                    "artifact_id": artifact_id,
                    "status": "completed",
                    "literature_source_count": (
                        len(literature_report.source_node_ids)
                        if hasattr(literature_report, "source_node_ids")
                        else 0
                    ),
                    "question": request.question,
                    "scope": request.scope,
                    "prior_knowledge_refs": prior_knowledge_refs,
                    "provider_metadata": provider_metadata,
                    "domain_context": domain_context,
                    "available_methods": list(available_methods),
                    "iteration_count": iteration_count,
                    "observation_count": len(observations),
                    "termination_reason": termination_reason,
                    "evidence_level": "computational",
                    "empirical_validation": "not_performed",
                })
            published_note_path = None
            vault = getattr(self._core, "_obsidian_vault", None)
            if vault is not None:
                try:
                    published_note_path = vault.publish_hypothesis_research_execution(
                        summary, artifact_id,
                    )
                except Exception as exc:
                    raise HypothesisResearchError(
                        "hypothesis report publication failed: "
                        + type(exc).__name__ + ": " + str(exc)[:1000]
                    ) from exc
            return HypothesisResearchResult(
                run_id=run_id,
                artifact_id=artifact_id,
                hypothesis_ids=tuple(sorted(hypotheses)),
                iteration_count=iteration_count,
                observation_count=len(observations),
                assessments=final_assessments,
                critiques=final_critiques,
                termination_reason=termination_reason,
                published_note_path=published_note_path,
                provider_metadata=provider_metadata,
                domain_context=domain_context,
                available_methods=available_methods,
            )

        except Exception as exc:
            try:
                with memory.transaction():
                    memory.append_node(run_node_id, "hypothesis_research_run", {
                        "run_id": run_id,
                        "question": request.question,
                        "scope": request.scope,
                        "prior_knowledge_refs": prior_knowledge_refs,
                        "provider_metadata": provider_metadata,
                        "status": "failed",
                        "failure_type": type(exc).__name__,
                        "failure_message": str(exc)[:1_000],
                        "iteration_count": iteration_count,
                        "observation_count": len(observations),
                        "evidence_level": "computational",
                    })
            except Exception:
                # Never mask the underlying research failure with status logging.
                pass
            raise

    def _validate_hypothesis_sources(
        self, hypotheses: tuple[HypothesisDraft, ...]
    ) -> None:
        """Require every cited source to resolve to a durable provenance node."""
        memory = self._core.graph_memory
        for hypothesis in hypotheses:
            for source_id in hypothesis.source_ids:
                try:
                    source = memory.get_node(source_id)
                except KeyError as exc:
                    raise HypothesisResearchError(
                        "hypothesis cites an unknown Graph Memory source: " + source_id
                    ) from exc
                if source.node_type not in {
                    "literature_source", "source", "source_snapshot",
                }:
                    raise HypothesisResearchError(
                        "hypothesis citation must target a source record, not "
                        + source.node_type
                    )

    @staticmethod
    def _validate_hypotheses(value: Any) -> tuple[HypothesisDraft, ...]:
        if type(value) is not tuple or len(value) > 32:
            raise HypothesisResearchError("provider must return a tuple of at most 32 hypotheses")
        if any(type(item) is not HypothesisDraft for item in value):
            raise HypothesisResearchError("provider returned an untyped hypothesis")
        statements = [item.statement for item in value]
        if len(set(statements)) != len(statements):
            raise HypothesisResearchError(
                "provider returned duplicate hypothesis statements with the same identity"
            )
        return value

    def _validate_plans(
        self, value: Any, *, hypothesis_ids: set[str], available_methods: set[str]
    ) -> tuple[ExperimentPlan, ...]:
        if type(value) is not tuple or len(value) > self.max_experiments_per_iteration:
            raise HypothesisResearchError(
                "provider must return a tuple within the experiment plan budget"
            )
        for plan in value:
            if type(plan) is not ExperimentPlan:
                raise HypothesisResearchError("provider returned an untyped experiment plan")
            if plan.method not in available_methods:
                raise HypothesisResearchError(
                    "experiment method is not registered: " + plan.method
                )
            if not set(plan.hypothesis_ids) <= hypothesis_ids:
                raise HypothesisResearchError("experiment plan references an unknown hypothesis")
            if len(canonicalize_to_bytes(plan.parameters)) > 32_768:
                raise HypothesisResearchError("experiment parameters exceed 32 KiB")
            if len(canonicalize_to_bytes(plan.input_payload)) > self.max_payload_bytes:
                raise HypothesisResearchError("experiment input exceeds the configured payload budget")
        return value

    @staticmethod
    def _validate_assessments(
        value: Any, hypothesis_ids: set[str],
        observations: dict[str, dict[str, Any]],
    ) -> tuple[HypothesisAssessment, ...]:
        if type(value) is not tuple or len(value) != len(hypothesis_ids):
            raise HypothesisResearchError("provider must assess every active hypothesis exactly once")
        seen: set[str] = set()
        for item in value:
            if type(item) is not HypothesisAssessment:
                raise HypothesisResearchError("provider returned an untyped hypothesis assessment")
            if item.hypothesis_id not in hypothesis_ids or item.hypothesis_id in seen:
                raise HypothesisResearchError("assessment contains an unknown or duplicate hypothesis")
            if not set(item.observation_ids) <= set(observations):
                raise HypothesisResearchError("assessment references an unknown observation")
            unrelated = sorted(
                observation_id for observation_id in item.observation_ids
                if item.hypothesis_id not in observations[observation_id].get("hypothesis_ids", [])
            )
            if unrelated:
                raise HypothesisResearchError(
                    "assessment references observations that did not test this hypothesis: "
                    + repr(unrelated)
                )
            if item.status in {
                "supported_by_computation", "contradicted_by_computation",
            }:
                if not item.observation_ids:
                    raise HypothesisResearchError(
                        "computational support/contradiction requires at least one observation"
                    )
                unsuccessful = sorted(
                    observation_id for observation_id in item.observation_ids
                    if observations[observation_id].get("status") != "succeeded"
                )
                if unsuccessful:
                    raise HypothesisResearchError(
                        "failed experiment observations cannot support or contradict a hypothesis: "
                        + repr(unsuccessful)
                    )
            seen.add(item.hypothesis_id)
        if seen != hypothesis_ids:
            raise HypothesisResearchError("assessment omitted one or more hypotheses")
        return value

    @staticmethod
    def _validate_critiques(
        value: Any, hypothesis_ids: set[str]
    ) -> tuple[HypothesisCritique, ...]:
        if type(value) is not tuple or len(value) != len(hypothesis_ids):
            raise HypothesisResearchError("provider must critique every active hypothesis exactly once")
        seen: set[str] = set()
        for item in value:
            if type(item) is not HypothesisCritique:
                raise HypothesisResearchError("provider returned an untyped hypothesis critique")
            if item.hypothesis_id not in hypothesis_ids or item.hypothesis_id in seen:
                raise HypothesisResearchError("critique contains an unknown or duplicate hypothesis")
            seen.add(item.hypothesis_id)
        if seen != hypothesis_ids:
            raise HypothesisResearchError("critique omitted one or more hypotheses")
        return value

    @staticmethod
    def _provider_hypotheses(hypotheses: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], ...]:
        return tuple(
            {"hypothesis_id": hypothesis_id, **record}
            for hypothesis_id, record in sorted(hypotheses.items())
        )

    @staticmethod
    def _assessment_dict(item: HypothesisAssessment) -> dict[str, Any]:
        return {
            "hypothesis_id": item.hypothesis_id,
            "status": item.status,
            "rationale": item.rationale,
            "confidence": format(float(item.confidence), ".17g"),
            "observation_ids": list(item.observation_ids),
        }

    @staticmethod
    def _critique_dict(item: HypothesisCritique) -> dict[str, Any]:
        return {
            "hypothesis_id": item.hypothesis_id,
            "weaknesses": list(item.weaknesses),
            "alternative_explanations": list(item.alternative_explanations),
            "discriminating_tests": list(item.discriminating_tests),
        }

    @staticmethod
    def _append_edge(
        memory: Any, run_id: str, relation: str,
        source_id: str, target_id: str, *,
        properties: dict[str, Any] | None = None,
    ) -> None:
        edge_id = _digest(b"FORESELL-HYPOTHESIS-GRAPH-EDGE-1", {
            "run_id": run_id,
            "relation": relation,
            "source_id": source_id,
            "target_id": target_id,
        })
        memory.append_edge(
            edge_id, source_id, target_id, relation,
            {"run_id": run_id, **(properties or {})},
        )
