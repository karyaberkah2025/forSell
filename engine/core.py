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

MAX_DRAFT_SOURCES = 64
MAX_DRAFT_CLAIMS = 256
MAX_DRAFT_EVIDENCE_LINKS = 2048
MAX_DRAFT_EXPERIMENTS = 64
MAX_SOURCE_CONTENT_BYTES = 2 * 1024 * 1024
MAX_TOTAL_DRAFT_TEXT_BYTES = 8 * 1024 * 1024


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

    def __init__(self, artifact_store: ContentAddressedArtifactStore):
        self._store = artifact_store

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

        try:
            bundle_artifact_id = self._store.put("research.bundle", bundle.canonical_bytes())
        except Exception as exc:
            raise ResearchExecutionError(
                ResearchStage.PUBLISHED, f"bundle publication failed: {type(exc).__name__}: {exc}"
            ) from exc
        events.append(StageEvent(
            ResearchStage.PUBLISHED, f"published verified bundle {bundle_artifact_id}"
        ))

        return ResearchExecution(
            request=request,
            bundle=bundle,
            verification=verification,
            bundle_artifact_id=bundle_artifact_id,
            source_artifact_ids=tuple(source_artifact_ids),
            events=tuple(events),
        )

    @staticmethod
    def _validate_request(request: ResearchRequest) -> None:
        if not isinstance(request, ResearchRequest):
            raise TypeError("request must be a ResearchRequest")
        limits = {"question": 16384, "scope": 1024, "author": 256, "created_at": 64}
        for name, max_length in limits.items():
            value = getattr(request, name)
            if type(value) is not str or not value.strip():
                raise ValueError(f"request.{name} must be a non-empty string")
            if len(value) > max_length:
                raise ValueError(f"request.{name} exceeds {max_length} characters")

    @staticmethod
    def _validate_draft(draft: ResearchDraft) -> None:
        """Validate provider output and resource bounds before writing any artifacts."""
        if not isinstance(draft, ResearchDraft):
            raise TypeError("provider must return a ResearchDraft")
        if type(draft.sources) is not tuple or not draft.sources:
            raise ValueError("research draft must contain a non-empty source tuple")
        if type(draft.claims) is not tuple or not draft.claims:
            raise ValueError("research draft must contain a non-empty claim tuple")
        if type(draft.experiments) is not tuple:
            raise ValueError("research draft experiments must be a tuple")
        if type(draft.limitations) is not tuple:
            raise ValueError("research draft limitations must be a tuple")
        if len(draft.sources) > MAX_DRAFT_SOURCES:
            raise ValueError(f"research draft exceeds {MAX_DRAFT_SOURCES} sources")
        if len(draft.claims) > MAX_DRAFT_CLAIMS:
            raise ValueError(f"research draft exceeds {MAX_DRAFT_CLAIMS} claims")
        if len(draft.experiments) > MAX_DRAFT_EXPERIMENTS:
            raise ValueError(f"research draft exceeds {MAX_DRAFT_EXPERIMENTS} experiments")
        if type(draft.title) is not str or not draft.title.strip() or len(draft.title) > 512:
            raise ValueError("research draft title must be non-empty and at most 512 characters")
        if type(draft.summary) is not str or not draft.summary.strip() or len(draft.summary) > 16384:
            raise ValueError("research draft summary must be non-empty and at most 16384 characters")

        total_text_bytes = 0

        def account_text(value: str, field: str, max_chars: int) -> int:
            nonlocal total_text_bytes
            if type(value) is not str or not value.strip():
                raise ValueError(f"{field} must be a non-empty string")
            if len(value) > max_chars:
                raise ValueError(f"{field} exceeds {max_chars} characters")
            try:
                size = len(value.encode("utf-8", errors="strict"))
            except UnicodeEncodeError as exc:
                raise ValueError(f"{field} contains invalid Unicode") from exc
            total_text_bytes += size
            if total_text_bytes > MAX_TOTAL_DRAFT_TEXT_BYTES:
                raise ValueError(
                    f"research draft text exceeds {MAX_TOTAL_DRAFT_TEXT_BYTES} UTF-8 bytes"
                )
            return size

        account_text(draft.title, "draft.title", 512)
        account_text(draft.summary, "draft.summary", 16384)

        for index, source in enumerate(draft.sources):
            if not isinstance(source, SourceMaterial):
                raise ValueError(f"source {index} must be SourceMaterial")
            account_text(source.uri, f"source {index}.uri", 4096)
            account_text(source.media_type, f"source {index}.media_type", 255)
            account_text(source.captured_at, f"source {index}.captured_at", 64)
            content_size = account_text(
                source.content, f"source {index}.content", MAX_SOURCE_CONTENT_BYTES
            )
            if content_size > MAX_SOURCE_CONTENT_BYTES:
                raise ValueError(
                    f"source {index}.content exceeds {MAX_SOURCE_CONTENT_BYTES} UTF-8 bytes"
                )

        evidence_count = 0
        for index, claim in enumerate(draft.claims):
            if not isinstance(claim, ClaimDraft):
                raise ValueError(f"claim {index} must be ClaimDraft")
            account_text(claim.statement, f"claim {index}.statement", 16384)
            if type(claim.evidence) is not tuple or not claim.evidence:
                raise ValueError(f"claim {index} must contain explicit evidence links")
            evidence_count += len(claim.evidence)
            if evidence_count > MAX_DRAFT_EVIDENCE_LINKS:
                raise ValueError(
                    f"research draft exceeds {MAX_DRAFT_EVIDENCE_LINKS} evidence links"
                )
            for evidence in claim.evidence:
                if not isinstance(evidence, EvidenceDraft):
                    raise ValueError("claim evidence entries must be EvidenceDraft")
                if type(evidence.source_index) is not int or not 0 <= evidence.source_index < len(draft.sources):
                    raise ValueError("evidence source_index references no supplied source")
                if not isinstance(evidence.relation, EvidenceRelation):
                    raise ValueError("evidence relation must be an EvidenceRelation")
                account_text(evidence.locator, "evidence locator", 4096)
                account_text(evidence.rationale, "evidence rationale", 4096)

        for index, item in enumerate(draft.experiments):
            if not isinstance(item, ExperimentDraft):
                raise ValueError(f"experiment {index} must be ExperimentDraft")
            account_text(item.name, f"experiment {index}.name", 512)
            account_text(item.protocol, f"experiment {index}.protocol", 16384)
            account_text(item.environment, f"experiment {index}.environment", 4096)
            account_text(item.started_at, f"experiment {index}.started_at", 64)
            if item.completed_at is not None:
                account_text(item.completed_at, f"experiment {index}.completed_at", 64)
            if type(item.source_indices) is not tuple:
                raise ValueError("experiment source_indices must be a tuple")
            if len(item.source_indices) > MAX_DRAFT_SOURCES:
                raise ValueError("experiment source_indices exceeds the source limit")
            if any(
                type(source_index) is not int
                or not 0 <= source_index < len(draft.sources)
                for source_index in item.source_indices
            ):
                raise ValueError("experiment source indices must reference supplied sources")

        for index, limitation in enumerate(draft.limitations):
            account_text(limitation, f"limitation {index}", 16384)
