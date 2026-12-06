"""Typed domain objects for reproducible research records.

The model deliberately separates source snapshots, claims, evidence links,
experiments, and research results. It does not execute code or grant capabilities.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import re
from typing import Any

_ID_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _text(value: str, field: str, *, max_length: int = 16_384) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field} contains invalid Unicode") from exc
    if len(value) > max_length:
        raise ValueError(f"{field} exceeds {max_length} characters")
    return value


def _id(value: str, field: str) -> str:
    if type(value) is not str or _ID_RE.fullmatch(value) is None:
        raise ValueError(f"{field} must be a 64-character lowercase SHA-256 digest")
    return value


def stable_id(kind: str, payload: dict[str, Any]) -> str:
    """Return a domain-separated identifier over canonical JSON-compatible data."""
    from engine.artifact_store import canonicalize_to_bytes

    _text(kind, "kind", max_length=64)
    digest = hashlib.sha256()
    digest.update(b"FRONTIER-LANE-L\x00")
    digest.update(kind.encode("utf-8") + b"\x00")
    digest.update(canonicalize_to_bytes(payload))
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    source_id: str
    uri: str
    captured_at: str
    media_type: str
    content_digest: str
    content_artifact_id: str
    text_digest: str | None = None
    publisher: str | None = None
    authors: tuple[str, ...] = ()
    published_at: str | None = None
    doi: str | None = None
    source_type: str | None = None
    peer_reviewed: bool | None = None
    independence_group: str | None = None

    def __post_init__(self) -> None:
        _id(self.source_id, "source_id")
        _text(self.uri, "uri", max_length=4096)
        _text(self.captured_at, "captured_at", max_length=64)
        _text(self.media_type, "media_type", max_length=255)
        _id(self.content_digest, "content_digest")
        _id(self.content_artifact_id, "content_artifact_id")
        if self.text_digest is not None:
            _id(self.text_digest, "text_digest")
        if self.publisher is not None:
            _text(self.publisher, "publisher", max_length=512)
        if type(self.authors) is not tuple:
            raise ValueError("authors must be a tuple")
        for author in self.authors:
            _text(author, "author", max_length=256)
        for name, value in (("published_at", self.published_at), ("doi", self.doi),
                            ("source_type", self.source_type),
                            ("independence_group", self.independence_group)):
            if value is not None:
                _text(value, name, max_length=512)
        if self.peer_reviewed is not None and type(self.peer_reviewed) is not bool:
            raise ValueError("peer_reviewed must be boolean or None")

    @classmethod
    def create(cls, *, uri: str, captured_at: str, media_type: str,
               content_digest: str, content_artifact_id: str,
               text_digest: str | None = None,
               publisher: str | None = None, authors: tuple[str, ...] = (),
               published_at: str | None = None, doi: str | None = None,
               source_type: str | None = None, peer_reviewed: bool | None = None,
               independence_group: str | None = None) -> "SourceSnapshot":
        body = {"uri": uri, "captured_at": captured_at, "media_type": media_type,
                "content_digest": content_digest, "content_artifact_id": content_artifact_id,
                "text_digest": text_digest, "publisher": publisher, "authors": list(authors),
                "published_at": published_at, "doi": doi, "source_type": source_type,
                "peer_reviewed": peer_reviewed, "independence_group": independence_group}
        return cls(
            source_id=stable_id("source-snapshot", body), uri=uri,
            captured_at=captured_at, media_type=media_type,
            content_digest=content_digest, content_artifact_id=content_artifact_id,
            text_digest=text_digest, publisher=publisher, authors=authors,
            published_at=published_at, doi=doi, source_type=source_type,
            peer_reviewed=peer_reviewed, independence_group=independence_group,
        )

    def to_dict(self) -> dict[str, Any]:
        return {"source_id": self.source_id, "uri": self.uri,
                "captured_at": self.captured_at, "media_type": self.media_type,
                "content_digest": self.content_digest,
                "content_artifact_id": self.content_artifact_id,
                "text_digest": self.text_digest, "publisher": self.publisher, "authors": list(self.authors),
                "published_at": self.published_at, "doi": self.doi,
                "source_type": self.source_type, "peer_reviewed": self.peer_reviewed,
                "independence_group": self.independence_group}


@dataclass(frozen=True, slots=True)
class Claim:
    claim_id: str
    statement: str
    created_at: str
    author: str
    scope: str

    def __post_init__(self) -> None:
        _id(self.claim_id, "claim_id")
        _text(self.statement, "statement")
        _text(self.created_at, "created_at", max_length=64)
        _text(self.author, "author", max_length=256)
        _text(self.scope, "scope", max_length=1024)

    @classmethod
    def create(cls, *, statement: str, created_at: str,
               author: str, scope: str) -> "Claim":
        body = {"statement": statement, "created_at": created_at,
                "author": author, "scope": scope}
        return cls(stable_id("claim", body), **body)

    def to_dict(self) -> dict[str, str]:
        return {"claim_id": self.claim_id, "statement": self.statement,
                "created_at": self.created_at, "author": self.author,
                "scope": self.scope}


class EvidenceRelation(str, Enum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    CONTEXTUALIZES = "contextualizes"


@dataclass(frozen=True, slots=True)
class EvidenceLink:
    link_id: str
    claim_id: str
    source_id: str
    relation: EvidenceRelation
    locator: str
    rationale: str

    def __post_init__(self) -> None:
        _id(self.link_id, "link_id")
        _id(self.claim_id, "claim_id")
        _id(self.source_id, "source_id")
        if not isinstance(self.relation, EvidenceRelation):
            raise ValueError("relation must be an EvidenceRelation")
        _text(self.locator, "locator", max_length=4096)
        _text(self.rationale, "rationale")

    @classmethod
    def create(cls, *, claim_id: str, source_id: str,
               relation: EvidenceRelation, locator: str,
               rationale: str) -> "EvidenceLink":
        body = {"claim_id": claim_id, "source_id": source_id,
                "relation": relation.value, "locator": locator,
                "rationale": rationale}
        return cls(stable_id("evidence-link", body), claim_id, source_id,
                   relation, locator, rationale)

    def to_dict(self) -> dict[str, str]:
        return {"link_id": self.link_id, "claim_id": self.claim_id,
                "source_id": self.source_id, "relation": self.relation.value,
                "locator": self.locator, "rationale": self.rationale}


@dataclass(frozen=True, slots=True)
class Experiment:
    experiment_id: str
    name: str
    protocol: str
    inputs: tuple[str, ...]
    environment: str
    started_at: str
    completed_at: str | None = None
    claim_ids: tuple[str, ...] = ()
    replication_of: str | None = None
    outcome: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        _id(self.experiment_id, "experiment_id")
        _text(self.name, "name", max_length=512)
        _text(self.protocol, "protocol")
        _text(self.environment, "environment", max_length=4096)
        _text(self.started_at, "started_at", max_length=64)
        if self.completed_at is not None:
            _text(self.completed_at, "completed_at", max_length=64)
        if type(self.inputs) is not tuple:
            raise ValueError("inputs must be a tuple of artifact IDs")
        for item in self.inputs:
            _id(item, "experiment input")
        if type(self.claim_ids) is not tuple:
            raise ValueError("claim_ids must be a tuple")
        for item in self.claim_ids:
            _id(item, "experiment claim")
        if self.replication_of is not None:
            _id(self.replication_of, "replication_of")
        if self.outcome is not None and type(self.outcome) is not dict:
            raise ValueError("outcome must be a dictionary or None")

    @classmethod
    def create(cls, *, name: str, protocol: str, inputs: tuple[str, ...],
               environment: str, started_at: str,
               completed_at: str | None = None, claim_ids: tuple[str, ...] = (),
               replication_of: str | None = None,
               outcome: dict[str, Any] | None = None) -> "Experiment":
        body = {"name": name, "protocol": protocol, "inputs": list(inputs),
                "environment": environment, "started_at": started_at,
                "completed_at": completed_at, "claim_ids": list(claim_ids),
                "replication_of": replication_of, "outcome": outcome}
        return cls(stable_id("experiment", body), name, protocol, inputs,
                   environment, started_at, completed_at, claim_ids,
                   replication_of, outcome)

    def to_dict(self) -> dict[str, Any]:
        return {"experiment_id": self.experiment_id, "name": self.name,
                "protocol": self.protocol, "protocol_digest": hashlib.sha256(
                    self.protocol.encode("utf-8")
                ).hexdigest(),
                "inputs": list(self.inputs), "environment": self.environment,
                "started_at": self.started_at, "completed_at": self.completed_at,
                "claim_ids": list(self.claim_ids), "replication_of": self.replication_of,
                "outcome": self.outcome}


@dataclass(frozen=True, slots=True)
class ResearchResult:
    result_id: str
    title: str
    summary: str
    claim_ids: tuple[str, ...]
    source_ids: tuple[str, ...]
    experiment_ids: tuple[str, ...]
    limitations: tuple[str, ...]
    created_at: str

    def __post_init__(self) -> None:
        _id(self.result_id, "result_id")
        _text(self.title, "title", max_length=512)
        _text(self.summary, "summary")
        _text(self.created_at, "created_at", max_length=64)
        for group_name, group in (("claim_ids", self.claim_ids),
                                  ("source_ids", self.source_ids),
                                  ("experiment_ids", self.experiment_ids)):
            if type(group) is not tuple:
                raise ValueError(f"{group_name} must be a tuple")
            for item in group:
                _id(item, group_name)
        if type(self.limitations) is not tuple:
            raise ValueError("limitations must be a tuple")
        for item in self.limitations:
            _text(item, "limitation")

    @classmethod
    def create(cls, *, title: str, summary: str, claim_ids: tuple[str, ...],
               source_ids: tuple[str, ...], experiment_ids: tuple[str, ...],
               limitations: tuple[str, ...], created_at: str) -> "ResearchResult":
        body = {"title": title, "summary": summary, "claim_ids": list(claim_ids),
                "source_ids": list(source_ids), "experiment_ids": list(experiment_ids),
                "limitations": list(limitations), "created_at": created_at}
        return cls(stable_id("research-result", body), title, summary, claim_ids,
                   source_ids, experiment_ids, limitations, created_at)

    def to_dict(self) -> dict[str, Any]:
        return {"result_id": self.result_id, "title": self.title,
                "summary": self.summary, "claim_ids": list(self.claim_ids),
                "source_ids": list(self.source_ids),
                "experiment_ids": list(self.experiment_ids),
                "limitations": list(self.limitations), "created_at": self.created_at}
