"""Executable Lane L Research Intelligence Core.

The core orchestrates a provider-produced research draft through source
persistence, evidence graph construction, independent verification, and
content-addressed publication. It does not pretend that structured input is
autonomous discovery: acquisition and analysis are explicit provider contracts.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from decimal import Decimal, InvalidOperation
import hashlib
import re
from typing import Any, Protocol

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.pbe import (
    Example as PBEExample, Expr as PBEExpr, SynthesisConfig, SynthesisResult,
    render as render_pbe, synthesize as synthesize_pbe, verify_program as verify_pbe_program,
)
from engine.domain import (
    Claim, EvidenceLink, EvidenceRelation, Experiment, ResearchResult,
    SourceSnapshot,
)
from engine.evidence import EvidenceGraph
from engine.research import ResearchBundle
from engine.verifier import VerificationReport
from engine.graph_memory import GraphMemory


class ResearchStage(str, Enum):
    ACCEPTED = "accepted"
    DRAFT_ACQUIRED = "draft_acquired"
    SOURCES_PERSISTED = "sources_persisted"
    EVIDENCE_GRAPH_BUILT = "evidence_graph_built"
    RESULT_ASSEMBLED = "result_assembled"
    VERIFIED = "verified"
    KNOWLEDGE_VALIDATED = "knowledge_validated"
    PUBLISHED = "published"


@dataclass(frozen=True, slots=True)
class ResearchRequest:
    question: str
    scope: str
    author: str
    created_at: str
    knowledge_context: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class SourceMaterial:
    uri: str
    media_type: str
    captured_at: str
    content: str
    publisher: str | None = None
    authors: tuple[str, ...] = ()
    published_at: str | None = None
    doi: str | None = None
    source_type: str | None = None
    peer_reviewed: bool | None = None
    independence_group: str | None = None


@dataclass(frozen=True, slots=True)
class EvidenceDraft:
    source_index: int
    relation: EvidenceRelation
    locator: str
    rationale: str


@dataclass(frozen=True, slots=True)
class ClaimDraft:
    statement: str
    evidence: tuple[EvidenceDraft, ...]


@dataclass(frozen=True, slots=True)
class ExperimentDraft:
    name: str
    protocol: str
    source_indices: tuple[int, ...]
    environment: str
    started_at: str
    completed_at: str | None = None
    claim_indices: tuple[int, ...] = ()
    replication_of: str | None = None
    outcome: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ResearchDraft:
    title: str
    summary: str
    sources: tuple[SourceMaterial, ...]
    claims: tuple[ClaimDraft, ...]
    experiments: tuple[ExperimentDraft, ...] = ()
    limitations: tuple[str, ...] = ()


class ResearchProvider(Protocol):
    """Adapter boundary for a search/reasoning system (future Qwen/Claude)."""

    def research(self, request: ResearchRequest) -> ResearchDraft:
        """Return source material, atomic claims, and explicit evidence links."""
        ...


@dataclass(frozen=True, slots=True)
class StageEvent:
    stage: ResearchStage
    detail: str


@dataclass(frozen=True, slots=True)
class PBEResearchExecution:
    name: str
    result: SynthesisResult
    artifact_id: str
    graph_node_id: str
    related_research_result_id: str | None
    published_note_path: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "FRONTIER-PBE-RESEARCH-EXECUTION-1",
            "name": self.name,
            "artifact_id": self.artifact_id,
            "graph_node_id": self.graph_node_id,
            "related_research_result_id": self.related_research_result_id,
            "published_note_path": self.published_note_path,
            "verified": self.result.verified,
            "cost": self.result.cost,
            "explored_candidates": self.result.explored_candidates,
            "training_examples": self.result.training_examples,
            "validation_examples": self.result.validation_examples,
            "counterexamples": list(self.result.counterexamples),
            "reason": self.result.reason,
        }


def _pbe_expr_dict(expression: PBEExpr) -> dict[str, Any]:
    value = list(expression.value) if expression.op == "field" else expression.value
    return {
        "op": expression.op,
        "value": value,
        "args": [_pbe_expr_dict(child) for child in expression.args],
    }


@dataclass(frozen=True, slots=True)
class ResearchExecution:
    request: ResearchRequest
    bundle: ResearchBundle
    verification: VerificationReport
    bundle_artifact_id: str
    source_artifact_ids: tuple[str, ...]
    events: tuple[StageEvent, ...]

    def to_dict(self) -> dict:
        return {
            "schema": "FRONTIER-RESEARCH-EXECUTION-1",
            "question": self.request.question,
            "scope": self.request.scope,
            "bundle_artifact_id": self.bundle_artifact_id,
            "source_artifact_ids": list(self.source_artifact_ids),
            "verification": self.verification.to_dict(),
            "events": [
                {"stage": event.stage.value, "detail": event.detail}
                for event in self.events
            ],
        }


class ResearchExecutionError(RuntimeError):
    def __init__(self, stage: ResearchStage, message: str):
        super().__init__(f"{stage.value}: {message}")
        self.stage = stage


class ResearchIntelligenceCore:
    """Run one bounded research job and publish only a verified bundle."""

    def __init__(self, artifact_store: ContentAddressedArtifactStore, graph_memory=None,
                 obsidian_vault=None, experiment_runner=None, *,
                 owns_artifact_store: bool = False, owns_graph_memory: bool = False,
                 workspace_path=None):
        if not isinstance(artifact_store, ContentAddressedArtifactStore):
            raise TypeError("artifact_store must be a ContentAddressedArtifactStore")
        self._store = artifact_store
        self._owns_artifact_store = owns_artifact_store
        self._workspace_path = (
            str(workspace_path) if workspace_path is not None
            else str(artifact_store.storage_dir.parent)
        )
        self._obsidian_vault = obsidian_vault
        self._experiment_runner = experiment_runner
        self._owns_graph_memory = False
        vault_memory = getattr(obsidian_vault, "memory", None) if obsidian_vault is not None else None
        if graph_memory is not None and vault_memory is not None and vault_memory is not graph_memory:
            raise ValueError("GraphMemory and ObsidianVault must share the same memory instance")
        if graph_memory is not None:
            self._graph_memory = graph_memory
            self._owns_graph_memory = owns_graph_memory
        elif vault_memory is not None:
            self._graph_memory = vault_memory
        else:
            # Every research workspace gets one durable graph alongside its artifacts.
            self._graph_memory = GraphMemory(self._store.storage_dir / "graph-memory.sqlite3")
            self._owns_graph_memory = True

    def close(self) -> None:
        """Close Graph Memory only when this core created and owns it."""
        if self._owns_graph_memory and self._graph_memory is not None:
            self._graph_memory.close()
            self._owns_graph_memory = False
        if self._owns_artifact_store:
            self._store.close()
            self._owns_artifact_store = False

    @classmethod
    def open_workspace(cls, workspace_dir, *, max_artifact_size=None):
        """Open a durable Research Core workspace with colocated artifacts and Graph Memory."""
        import os
        import stat
        from pathlib import Path

        root = Path(workspace_dir).expanduser()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        root = root.resolve(strict=True)
        root_stat = os.stat(root, follow_symlinks=False)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise NotADirectoryError(str(root))
        if root_stat.st_uid != os.geteuid():
            raise PermissionError("workspace directory must be owned by the effective UID")
        if stat.S_IMODE(root_stat.st_mode) & 0o077:
            raise PermissionError("workspace directory must have owner-only permissions (0700)")
        artifacts_dir = root / "artifacts"
        if max_artifact_size is None:
            store = ContentAddressedArtifactStore(artifacts_dir)
        else:
            store = ContentAddressedArtifactStore(
                artifacts_dir, max_artifact_size=max_artifact_size,
            )
        memory = GraphMemory(root / "graph-memory.sqlite3")
        try:
            return cls(
                store, graph_memory=memory, owns_artifact_store=True,
                owns_graph_memory=True, workspace_path=root,
            )
        except Exception:
            memory.close()
            store.close()
            raise

    @classmethod
    def from_environment(cls, *, workspace_dir=None):
        """Open the configured persistent workspace; requires an explicit durable path."""
        import os

        configured = workspace_dir or os.environ.get("FORESELL_WORKSPACE_DIR")
        if type(configured) is not str or not configured.strip():
            raise ValueError(
                "Set FORESELL_WORKSPACE_DIR or pass workspace_dir to open a durable workspace"
            )
        return cls.open_workspace(configured)

    @property
    def workspace_path(self) -> str:
        return self._workspace_path

    def __enter__(self) -> "ResearchIntelligenceCore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def artifact_store(self):
        """The content-addressed store used by this durable research workspace."""
        return self._store

    @property
    def graph_memory(self):
        """The workspace's persistent append-only research graph."""
        return self._graph_memory

    def experiment_methods(self) -> tuple[str, ...]:
        """Return the fixed built-in execution method identifiers."""
        if self._experiment_runner is None:
            from engine.experiment_runner import ExperimentRunner
            self._experiment_runner = ExperimentRunner(self._store, self._graph_memory)
        return self._experiment_runner.methods()

    def run_hypothesis_research(
        self, request, provider, *, max_iterations: int = 3, literature_acquirer=None,
    ):
        """Run the multi-stage falsifiable hypothesis workflow against this workspace."""
        from engine.hypothesis_engine import HypothesisResearchEngine
        return HypothesisResearchEngine(
            self, literature_acquirer=literature_acquirer,
        ).run(request, provider, max_iterations=max_iterations)

    def run_hypothesis_research_from_environment(
        self, request, *, provider_name: str | None = None,
        model: str | None = None, max_iterations: int = 3,
        acquire_literature: bool = True,
    ):
        """Run with a real OpenAI/Anthropic API provider configured via environment."""
        from engine.model_providers import hypothesis_provider_from_environment
        provider = hypothesis_provider_from_environment(
            provider=provider_name, model=model,
        )
        acquirer = None
        if acquire_literature:
            from engine.literature_sources import LiteratureKnowledgeAcquirer
            acquirer = LiteratureKnowledgeAcquirer()
        return self.run_hypothesis_research(
            request, provider, max_iterations=max_iterations,
            literature_acquirer=acquirer,
        )

    def run_experiment(self, request):
        """Execute a registered computational method and persist its run provenance."""
        if self._experiment_runner is None:
            from engine.experiment_runner import ExperimentRunner
            memory = self._graph_memory or getattr(self._obsidian_vault, "memory", None)
            self._experiment_runner = ExperimentRunner(self._store, memory)
        return self._experiment_runner.run(request)

    def add_scholar_opinion(
        self, *, scholar: str, work: str, position_summary: str,
        source_uri: str, edition: str, locator: str,
        school_or_method: str | None = None,
        disagreement_note: str | None = None,
    ) -> dict[str, Any]:
        """Persist an attributed Islamic scholarly position with explicit verification status."""
        from engine.islamic_scholarship import register_scholar_opinion

        record = register_scholar_opinion(
            scholar=scholar,
            work=work,
            position_summary=position_summary,
            source_uri=source_uri,
            edition=edition,
            locator=locator,
            school_or_method=school_or_method,
            disagreement_note=disagreement_note,
        )
        artifact_id = self._store.put(
            "research.islamic_scholar_opinion",
            canonicalize_to_bytes(record),
        )
        node_digest = hashlib.sha256(
            canonicalize_to_bytes({
                "scholar": scholar, "work": work, "source_uri": source_uri,
                "edition": edition, "locator": locator,
            })
        ).hexdigest()
        node_id = "islamic-scholar-opinion-" + node_digest
        node_content = {
            **record,
            "source_artifact_id": artifact_id,
            "graph_node_id": node_id,
        }
        self._graph_memory.append_node(
            node_id, "islamic_scholarly_interpretation", node_content,
        )
        # Expose the immutable record under its 64-hex artifact ID so hypotheses can cite it.
        self._graph_memory.append_node(
            artifact_id,
            "literature_source",
            {
                "schema": "FORESELL-LITERATURE-RECORD-1",
                "provider": "forSell Islamic Scholarship",
                "record_id": artifact_id,
                "title": scholar + " — " + work,
                "uri": source_uri,
                "source_type": "islamic_scholarly_interpretation",
                "scholar": scholar,
                "work": work,
                "position_summary": position_summary,
                "edition": edition,
                "locator": locator,
                "school_or_method": school_or_method,
                "disagreement_note": disagreement_note,
                "text_verified": False,
                "position_status": "user_attested_not_independently_verified",
                "empirical_validation_status": "not_assessed",
                "source_artifact_id": artifact_id,
                "content_scope": (
                    "Attributed scholarly position supplied by a user; bibliographic locator "
                    "is recorded but the quoted source text has not been independently checked"
                ),
            },
        )
        self._graph_memory.append_edge(
            "scholar-opinion-source-" + node_digest + "-" + artifact_id,
            node_id,
            artifact_id,
            "HAS_SOURCE_RECORD",
        )
        artifact_node_id = "artifact-" + artifact_id
        self._graph_memory.append_node(
            artifact_node_id,
            "research_artifact",
            {
                "artifact_id": artifact_id,
                "artifact_kind": "research.islamic_scholar_opinion",
                "digest": artifact_id,
            },
        )
        self._graph_memory.append_edge(
            "scholar-opinion-artifact-" + node_digest + "-" + artifact_id,
            node_id,
            artifact_node_id,
            "HAS_SOURCE_ARTIFACT",
        )
        return {
            **record,
            "source_artifact_id": artifact_id,
            "graph_node_id": node_id,
            "graph_persisted": True,
        }

    def retrieve_knowledge(self, query: str, limit: int = 10,
                          max_depth: int = 1) -> tuple[Any, ...]:
        """Retrieve persisted knowledge and provenance neighbors for a Research Core task."""
        memory = self._graph_memory or getattr(self._obsidian_vault, "memory", None)
        if memory is None:
            raise RuntimeError("Research Core has no persistent GraphMemory configured")
        return memory.retrieve_context(query, limit=limit, max_depth=max_depth)

    def retrieve_knowledge_context(
        self, query: str, limit: int = 10, max_depth: int = 1,
        *, max_edges: int = 128,
    ) -> tuple[dict[str, Any], ...]:
        """Retrieve bounded node excerpts together with their typed graph relationships."""
        nodes = self.retrieve_knowledge(query, limit=limit, max_depth=max_depth)
        if not nodes:
            return ()
        memory = self._graph_memory or getattr(self._obsidian_vault, "memory", None)
        edge_reader = getattr(memory, "edges_for_nodes", None)
        relationships: dict[str, list[dict[str, Any]]] = {
            node.node_id: [] for node in nodes
        }
        if callable(edge_reader):
            edges = edge_reader(tuple(relationships), limit=max_edges)
            for edge in edges:
                item = {
                    "edge_id": edge.edge_id,
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "relation": edge.relation,
                    "properties": edge.properties,
                }
                for endpoint in (edge.source_id, edge.target_id):
                    if endpoint in relationships and len(relationships[endpoint]) < 16:
                        relationships[endpoint].append(item)
        return tuple(
            self._knowledge_context_record(
                node, relationships=tuple(relationships[node.node_id]),
            )
            for node in nodes
        )

    @staticmethod
    def _knowledge_context_record(
        node: Any, *, relationships: tuple[dict[str, Any], ...] = (),
    ) -> dict[str, Any]:
        """Create a bounded, version-pinned excerpt for the research provider."""
        allowed = (
            "title", "statement", "summary", "body", "text", "path", "uri",
            "content_artifact_id", "digest", "tags", "verification_scope",
            "reason", "rendered_program", "abstract", "authors", "journal",
            "published_at", "doi", "provider", "record_id", "source_type",
            "peer_reviewed", "captured_at", "query", "total_hits",
            "registry_status", "study_type", "phases", "conditions",
            "interventions", "primary_outcomes", "start_date", "completion_date",
            "lead_sponsor", "results_available", "source_metadata",
            "source_artifact_id", "literature_search_id",
            "scholar", "work", "position_summary", "source_uri", "edition",
            "locator", "school_or_method", "disagreement_note", "evidence_type",
            "text_verified", "source_locator_provided", "position_status",
            "empirical_validation_status", "content_scope",
        )
        excerpt: dict[str, Any] = {}
        truncated = False
        for key in allowed:
            if key not in node.content:
                continue
            value = node.content[key]
            if type(value) is str:
                encoded = value.encode("utf-8")
                if len(encoded) > 6000:
                    value = encoded[:6000].decode("utf-8", errors="ignore")
                    truncated = True
                excerpt[key] = value
            elif type(value) in (int, bool) or value is None:
                excerpt[key] = value
            elif type(value) is list:
                excerpt[key] = [
                    (item.encode("utf-8")[:512].decode("utf-8", errors="ignore")
                     if type(item) is str else item)
                    for item in value[:32]
                    if type(item) in (str, int, bool) or item is None
                ]
                truncated = truncated or len(value) > 32
        relationship_records = []
        for relationship in relationships[:16]:
            if type(relationship) is not dict:
                continue
            properties = relationship.get("properties", {})
            selected_properties = {}
            if type(properties) is dict:
                for key in (
                    "locator", "rationale", "artifact_id", "provider",
                    "context_version", "context_node_type",
                ):
                    value = properties.get(key)
                    if type(value) is str:
                        selected_properties[key] = value[:2_000]
                    elif type(value) in (int, bool) or value is None:
                        selected_properties[key] = value
            relationship_records.append({
                "edge_id": str(relationship.get("edge_id", ""))[:128],
                "source_id": str(relationship.get("source_id", ""))[:512],
                "target_id": str(relationship.get("target_id", ""))[:512],
                "relation": str(relationship.get("relation", ""))[:128],
                "properties": selected_properties,
            })
        return {
            "node_id": node.node_id,
            "node_type": node.node_type,
            "version": node.version,
            "content": excerpt,
            "relationships": relationship_records,
            "truncated": truncated,
        }

    def synthesize_program(
        self,
        name: str,
        training_examples: tuple[PBEExample, ...],
        validation_examples: tuple[PBEExample, ...],
        config: SynthesisConfig | None = None,
        related_research_result_id: str | None = None,
    ) -> PBEResearchExecution:
        """Run PBE, independently verify it, and persist its artifact and graph record."""
        if type(name) is not str or not name.strip() or len(name) > 512:
            raise ValueError("synthesis name must be a non-empty string of at most 512 characters")
        if related_research_result_id is not None and (
                type(related_research_result_id) is not str or
                re.fullmatch(r"[0-9a-f]{64}", related_research_result_id) is None):
            raise ValueError("related_research_result_id must be a SHA-256 research result ID")
        training = tuple(training_examples)
        validation = tuple(validation_examples)
        cfg = config or SynthesisConfig()
        memory = self._graph_memory or getattr(self._obsidian_vault, "memory", None)
        if related_research_result_id is not None:
            if memory is None:
                raise ValueError("related research result requires persistent GraphMemory")
            related_node = memory.get_node(related_research_result_id)
            if related_node.node_type != "research_result":
                raise ValueError("related node must be a research_result")
        result = synthesize_pbe(training, validation, cfg)
        if result.program is not None:
            training_failures = verify_pbe_program(result.program, training)
            validation_failures = verify_pbe_program(result.program, validation)
            if training_failures or validation_failures:
                result = replace(
                    result, verified=False,
                    counterexamples=tuple(sorted(set(
                        result.counterexamples + validation_failures
                    ))),
                    reason="independent reference interpreter rejected candidate",
                )
            elif not validation:
                result = replace(
                    result, verified=False,
                    reason="candidate fits training data; held-out validation required",
                )
            else:
                result = replace(result, verified=True)

        program_data = _pbe_expr_dict(result.program) if result.program is not None else None
        payload = {
            "schema": "FRONTIER-PBE-SYNTHESIS-ARTIFACT-1",
            "dsl": "FRONTIER-PBE-DSL-1",
            "name": name,
            "config": {
                "max_cost": cfg.max_cost,
                "max_candidates": cfg.max_candidates,
                "max_per_training_signature": cfg.max_per_training_signature,
            },
            "training": [{"input": item.input, "output": item.output} for item in training],
            "validation": [{"input": item.input, "output": item.output} for item in validation],
            "program": program_data,
            "rendered_program": render_pbe(result.program) if result.program is not None else None,
            "verified": result.verified,
            "cost": result.cost,
            "explored_candidates": result.explored_candidates,
            "counterexamples": list(result.counterexamples),
            "reason": result.reason,
        }
        artifact_id = self._store.put("pbe.synthesis", canonicalize_to_bytes(payload))
        node_id = "pbe-synthesis:" + artifact_id
        if memory is not None:
            with memory.transaction():
                memory.append_node(node_id, "program_synthesis", {
                    "name": name,
                    "artifact_id": artifact_id,
                    "dsl": "FRONTIER-PBE-DSL-1",
                    "verified": result.verified,
                    "cost": result.cost,
                    "explored_candidates": result.explored_candidates,
                    "training_examples": result.training_examples,
                    "validation_examples": result.validation_examples,
                    "counterexamples": list(result.counterexamples),
                    "rendered_program": payload["rendered_program"],
                    "reason": result.reason,
                })
                if related_research_result_id is not None:
                    edge_id = "pbe-research-edge:" + hashlib.sha256(
                        (node_id + "\0" + related_research_result_id).encode("utf-8")
                    ).hexdigest()
                    memory.append_edge(
                        edge_id, node_id, related_research_result_id, "SYNTHESIZES_FOR",
                        {"artifact_id": artifact_id, "verified": result.verified},
                    )
        note_path = None
        if self._obsidian_vault is not None:
            try:
                note_path = self._obsidian_vault.publish_synthesis_execution(
                    name, result, artifact_id, related_research_result_id
                )
            except Exception as exc:
                raise ResearchExecutionError(
                    ResearchStage.PUBLISHED,
                    f"PBE Obsidian publication failed: {type(exc).__name__}: {exc}",
                ) from exc
        return PBEResearchExecution(
            name, result, artifact_id, node_id, related_research_result_id, note_path
        )

    def run(self, request: ResearchRequest, provider: ResearchProvider) -> ResearchExecution:
        events = [StageEvent(ResearchStage.ACCEPTED, "request accepted")]
        self._validate_request(request)
        memory = self._graph_memory or getattr(self._obsidian_vault, "memory", None)
        if memory is not None and not request.knowledge_context and re.search(
                r"[^\W_]", request.question, flags=re.UNICODE):
            try:
                validation_report = memory.validate_knowledge(persist=False)
                claim_validation = {
                    item["claim_id"]: {
                        "status": item["status"],
                        "truth_assessment": item["truth_assessment"],
                        "supporting_evidence_count": item["supporting_evidence_count"],
                        "contradicting_evidence_count": item["contradicting_evidence_count"],
                    }
                    for item in validation_report["claims"]
                }
                prior_nodes = memory.retrieve_context(request.question, limit=6, max_depth=1)
            except ValueError:
                prior_nodes = ()
                claim_validation = {}
            context_records = []
            for node in prior_nodes:
                record = self._knowledge_context_record(node)
                if node.node_type == "claim":
                    record["validation"] = claim_validation.get(node.node_id, {
                        "status": "not_audited",
                        "truth_assessment": "not_determined",
                    })
                    record["instruction"] = (
                        "Treat this as a recorded claim, not an established fact; "
                        "evaluate its cited evidence and any recorded contradictions."
                    )
                context_records.append(record)
            request = replace(request, knowledge_context=tuple(context_records))

        try:
            draft = provider.research(request)
        except Exception as exc:
            raise ResearchExecutionError(
                ResearchStage.DRAFT_ACQUIRED, f"provider failed: {type(exc).__name__}: {exc}"
            ) from exc
        self._validate_draft(draft)
        events.append(StageEvent(
            ResearchStage.DRAFT_ACQUIRED,
            f"received {len(draft.sources)} sources, {len(draft.claims)} claims",
        ))

        source_records: list[SourceSnapshot] = []
        source_artifact_ids: list[str] = []
        for index, source in enumerate(draft.sources):
            payload = {
                "schema": "FRONTIER-SOURCE-SNAPSHOT-CONTENT-1",
                "uri": source.uri,
                "media_type": source.media_type,
                "content": source.content,
                "source_metadata": {
                    "publisher": source.publisher,
                    "authors": list(source.authors),
                    "published_at": source.published_at,
                    "doi": source.doi,
                    "source_type": source.source_type,
                    "peer_reviewed": source.peer_reviewed,
                    "independence_group": source.independence_group,
                },
            }
            canonical_content = canonicalize_to_bytes(payload)
            try:
                artifact_id = self._store.put("source.snapshot", canonical_content)
            except Exception as exc:
                raise ResearchExecutionError(
                    ResearchStage.SOURCES_PERSISTED,
                    f"could not persist source {index}: {type(exc).__name__}: {exc}",
                ) from exc
            source_artifact_ids.append(artifact_id)
            source_records.append(SourceSnapshot.create(
                uri=source.uri,
                captured_at=source.captured_at,
                media_type=source.media_type,
                content_digest=hashlib.sha256(canonical_content).hexdigest(),
                content_artifact_id=artifact_id,
                text_digest=hashlib.sha256(source.content.encode("utf-8")).hexdigest(),
                publisher=source.publisher,
                authors=source.authors,
                published_at=source.published_at,
                doi=source.doi,
                source_type=source.source_type,
                peer_reviewed=source.peer_reviewed,
                independence_group=source.independence_group,
            ))
        events.append(StageEvent(
            ResearchStage.SOURCES_PERSISTED,
            f"persisted {len(source_records)} immutable source snapshots",
        ))

        graph = EvidenceGraph()
        for source in source_records:
            graph.add_source(source)

        claim_records: list[Claim] = []
        for claim_index, claim_draft in enumerate(draft.claims):
            claim = Claim.create(
                statement=claim_draft.statement,
                created_at=request.created_at,
                author=request.author,
                scope=request.scope,
            )
            graph.add_claim(claim)
            claim_records.append(claim)
            for evidence in claim_draft.evidence:
                if evidence.source_index >= len(source_records):
                    raise ResearchExecutionError(
                        ResearchStage.EVIDENCE_GRAPH_BUILT,
                        f"claim {claim_index} references missing source index {evidence.source_index}",
                    )
                graph.add_link(EvidenceLink.create(
                    claim_id=claim.claim_id,
                    source_id=source_records[evidence.source_index].source_id,
                    relation=evidence.relation,
                    locator=evidence.locator,
                    rationale=evidence.rationale,
                ))
        events.append(StageEvent(
            ResearchStage.EVIDENCE_GRAPH_BUILT,
            f"built graph with {len(graph.claims)} claims and {len(graph.links)} evidence links",
        ))
        experiments: list[Experiment] = []
        for experiment_index, item in enumerate(draft.experiments):
            if any(index >= len(source_records) for index in item.source_indices):
                raise ResearchExecutionError(
                    ResearchStage.RESULT_ASSEMBLED,
                    f"experiment {experiment_index} references a missing source index",
                )
            if item.replication_of is not None:
                if memory is None:
                    raise ResearchExecutionError(
                        ResearchStage.RESULT_ASSEMBLED,
                        "replication_of requires persistent GraphMemory",
                    )
                try:
                    original_experiment = memory.get_node(item.replication_of)
                except KeyError as exc:
                    raise ResearchExecutionError(
                        ResearchStage.RESULT_ASSEMBLED,
                        "replication_of references an unknown experiment",
                    ) from exc
                if original_experiment.node_type != "experiment":
                    raise ResearchExecutionError(
                        ResearchStage.RESULT_ASSEMBLED,
                        "replication_of must reference an experiment node",
                    )
            experiments.append(Experiment.create(
                name=item.name,
                protocol=item.protocol,
                inputs=tuple(source_records[index].content_artifact_id
                             for index in item.source_indices),
                environment=item.environment,
                started_at=item.started_at,
                completed_at=item.completed_at,
                claim_ids=tuple(claim_records[index].claim_id for index in item.claim_indices),
                replication_of=item.replication_of,
                outcome=item.outcome,
            ))

        result = ResearchResult.create(
            title=draft.title,
            summary=draft.summary,
            claim_ids=tuple(item.claim_id for item in claim_records),
            source_ids=tuple(item.source_id for item in source_records),
            experiment_ids=tuple(item.experiment_id for item in experiments),
            limitations=draft.limitations,
            created_at=request.created_at,
        )
        bundle = ResearchBundle(result, graph, tuple(experiments))
        events.append(StageEvent(
            ResearchStage.RESULT_ASSEMBLED, "research result and reproducible bundle assembled"
        ))

        verification = bundle.verify(self._store)
        if not verification.valid:
            raise ResearchExecutionError(
                ResearchStage.VERIFIED,
                "independent verification failed: " + "; ".join(verification.errors),
            )
        events.append(StageEvent(
            ResearchStage.VERIFIED,
            f"verifier PASS; warnings={len(verification.warnings)}",
        ))
        if memory is not None:
            try:
                memory.persist_research_bundle(
                    graph, result, tuple(experiments), verification.to_dict(),
                    request.knowledge_context,
                )
                validation_report = memory.validate_knowledge(persist=True)
                events.append(StageEvent(
                    ResearchStage.KNOWLEDGE_VALIDATED,
                    "knowledge provenance audit persisted; "
                    + f"claims={validation_report['summary']['claim_count']}, "
                    + f"conflicts={validation_report['summary']['conflicted']}, "
                    + f"insufficient={validation_report['summary']['insufficient_evidence']}",
                ))
            except Exception as exc:
                raise ResearchExecutionError(
                    ResearchStage.PUBLISHED,
                    f"persistent graph memory write failed: {type(exc).__name__}: {exc}",
                ) from exc

        try:
            bundle_artifact_id = self._store.put("research.bundle", bundle.canonical_bytes())
        except Exception as exc:
            raise ResearchExecutionError(
                ResearchStage.PUBLISHED, f"bundle publication failed: {type(exc).__name__}: {exc}"
            ) from exc
        events.append(StageEvent(
            ResearchStage.PUBLISHED, f"published verified bundle {bundle_artifact_id}"
        ))

        execution = ResearchExecution(
            request=request,
            bundle=bundle,
            verification=verification,
            bundle_artifact_id=bundle_artifact_id,
            source_artifact_ids=tuple(source_artifact_ids),
            events=tuple(events),
        )
        if self._obsidian_vault is not None:
            try:
                self._obsidian_vault.publish_research_execution(execution, self._store)
            except Exception as exc:
                raise ResearchExecutionError(
                    ResearchStage.PUBLISHED,
                    f"Obsidian vault publication failed: {type(exc).__name__}: {exc}",
                ) from exc
        return execution

    @staticmethod
    def _validate_request(request: ResearchRequest) -> None:
        if not isinstance(request, ResearchRequest):
            raise TypeError("request must be a ResearchRequest")
        for name in ("question", "scope", "author", "created_at"):
            value = getattr(request, name)
            if type(value) is not str or not value.strip():
                raise ValueError(f"request.{name} must be a non-empty string")
        if (type(request.knowledge_context) is not tuple or
                any(type(item) is not dict for item in request.knowledge_context)):
            raise ValueError("request.knowledge_context must be a tuple of dictionaries")

    @staticmethod
    def _validate_draft(draft: ResearchDraft) -> None:
        if not isinstance(draft, ResearchDraft):
            raise TypeError("provider must return a ResearchDraft")
        if not draft.sources:
            raise ValueError("research draft must contain at least one source")
        if not draft.claims:
            raise ValueError("research draft must contain at least one claim")
        if not draft.title.strip() or not draft.summary.strip():
            raise ValueError("research draft title and summary are required")
        for index, source in enumerate(draft.sources):
            for field_name in ("uri", "media_type", "captured_at", "content"):
                value = getattr(source, field_name)
                if type(value) is not str or not value.strip():
                    raise ValueError(f"source {index}.{field_name} must be non-empty")
        for index, source in enumerate(draft.sources):
            if type(source.authors) is not tuple or any(
                    type(author) is not str or not author.strip() for author in source.authors):
                raise ValueError(f"source {index}.authors must be a tuple of non-empty strings")
            for field_name in ("publisher", "published_at", "doi", "source_type",
                               "independence_group"):
                value = getattr(source, field_name)
                if value is not None and (type(value) is not str or not value.strip()):
                    raise ValueError(f"source {index}.{field_name} must be a non-empty string or None")
            if source.peer_reviewed is not None and type(source.peer_reviewed) is not bool:
                raise ValueError(f"source {index}.peer_reviewed must be boolean or None")
        for index, claim in enumerate(draft.claims):
            if not claim.statement.strip():
                raise ValueError(f"claim {index}.statement must be non-empty")
            if not claim.evidence:
                raise ValueError(f"claim {index} must have explicit evidence")
            for evidence in claim.evidence:
                if type(evidence.source_index) is not int or evidence.source_index < 0:
                    raise ValueError("evidence source_index must be a non-negative integer")
                if not isinstance(evidence.relation, EvidenceRelation):
                    raise ValueError("evidence relation must be an EvidenceRelation")
                if not evidence.locator.strip() or not evidence.rationale.strip():
                    raise ValueError("evidence locator and rationale are required")
        for item in draft.experiments:
            if any(type(index) is not int or index < 0 for index in item.source_indices):
                raise ValueError("experiment source indices must be non-negative integers")
            if type(item.claim_indices) is not tuple or any(
                    type(index) is not int or index < 0 or index >= len(draft.claims)
                    for index in item.claim_indices):
                raise ValueError("experiment claim_indices must reference existing claims")
            if item.replication_of is not None and (
                    type(item.replication_of) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", item.replication_of) is None):
                raise ValueError("replication_of must be a SHA-256 experiment ID")
            if item.outcome is not None and type(item.outcome) is not dict:
                raise ValueError("experiment outcome must be a dictionary or None")
            if item.outcome is not None:
                if not all(key in item.outcome for key in ("metric", "value", "unit")):
                    raise ValueError("experiment outcome requires metric, value, and unit")
                if (type(item.outcome["metric"]) is not str or not item.outcome["metric"].strip()
                        or type(item.outcome["unit"]) is not str or not item.outcome["unit"].strip()):
                    raise ValueError("experiment outcome metric and unit must be non-empty strings")
                if type(item.outcome["value"]) not in (int, str):
                    raise ValueError("experiment outcome value must be an integer or decimal string")
                try:
                    numeric_value = Decimal(str(item.outcome["value"]))
                    if not numeric_value.is_finite():
                        raise InvalidOperation
                except (InvalidOperation, ValueError) as exc:
                    raise ValueError("experiment outcome value must be a finite decimal") from exc
                has_error = "standard_error" in item.outcome
                has_n = "sample_size" in item.outcome
                if has_error != has_n:
                    raise ValueError("standard_error and sample_size must be provided together")
                if has_error:
                    if type(item.outcome["sample_size"]) is not int or item.outcome["sample_size"] < 2:
                        raise ValueError("experiment sample_size must be an integer >= 2")
                    if type(item.outcome["standard_error"]) not in (int, str):
                        raise ValueError("standard_error must be an integer or decimal string")
                    try:
                        standard_error = Decimal(str(item.outcome["standard_error"]))
                        if not standard_error.is_finite() or standard_error <= 0:
                            raise InvalidOperation
                    except (InvalidOperation, ValueError) as exc:
                        raise ValueError("standard_error must be a positive finite decimal") from exc
