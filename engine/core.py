"""Executable Lane L Research Intelligence Core.

The core orchestrates a provider-produced research draft through source
persistence, evidence graph construction, independent verification, and
content-addressed publication. It does not pretend that structured input is
autonomous discovery: acquisition and analysis are explicit provider contracts.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
from typing import Protocol

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.domain import (
    Claim, EvidenceLink, EvidenceRelation, Experiment, ResearchResult,
    SourceSnapshot,
)
from engine.evidence import EvidenceGraph
from engine.research import ResearchBundle
from engine.verifier import VerificationReport


class ResearchStage(str, Enum):
    ACCEPTED = "accepted"
    DRAFT_ACQUIRED = "draft_acquired"
    SOURCES_PERSISTED = "sources_persisted"
    EVIDENCE_GRAPH_BUILT = "evidence_graph_built"
    RESULT_ASSEMBLED = "result_assembled"
    VERIFIED = "verified"
    PUBLISHED = "published"


@dataclass(frozen=True, slots=True)
class ResearchRequest:
    question: str
    scope: str
    author: str
    created_at: str


@dataclass(frozen=True, slots=True)
class SourceMaterial:
    uri: str
    media_type: str
    captured_at: str
    content: str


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
                 obsidian_vault=None):
        self._store = artifact_store
        self._graph_memory = graph_memory
        self._obsidian_vault = obsidian_vault
        if (graph_memory is not None and obsidian_vault is not None and
                getattr(obsidian_vault, "memory", None) is not graph_memory):
            raise ValueError("GraphMemory and ObsidianVault must share the same memory instance")

    def run(self, request: ResearchRequest, provider: ResearchProvider) -> ResearchExecution:
        events = [StageEvent(ResearchStage.ACCEPTED, "request accepted")]
        self._validate_request(request)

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
            experiments.append(Experiment.create(
                name=item.name,
                protocol=item.protocol,
                inputs=tuple(source_records[index].content_artifact_id
                             for index in item.source_indices),
                environment=item.environment,
                started_at=item.started_at,
                completed_at=item.completed_at,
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
        if self._graph_memory is not None:
            try:
                self._graph_memory.persist_research_bundle(
                    graph, result, tuple(experiments), verification.to_dict()
                )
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
                self._obsidian_vault.publish_research_execution(execution)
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
