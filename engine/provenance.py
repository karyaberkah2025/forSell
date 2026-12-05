"""Source provenance checks; this module records lineage, not source truth."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from engine.domain import SourceSnapshot


@dataclass(frozen=True, slots=True)
class ProvenanceCheck:
    source_id: str
    valid: bool
    errors: tuple[str, ...]


def digest_bytes(content: bytes) -> str:
    if type(content) is not bytes:
        raise TypeError("content must be exact bytes")
    return hashlib.sha256(content).hexdigest()


def verify_snapshot_content(source: SourceSnapshot, content: bytes) -> ProvenanceCheck:
    actual = digest_bytes(content)
    errors = () if actual == source.content_digest else (
        f"content digest mismatch: expected {source.content_digest}, got {actual}",
    )
    return ProvenanceCheck(source.source_id, not errors, errors)


def verify_artifact_reference(source: SourceSnapshot, artifact_store) -> ProvenanceCheck:
    """Verify stored bytes through the existing content-addressed store."""
    try:
        content = artifact_store.get_bytes("source.snapshot", source.content_artifact_id)
    except (OSError, ValueError, RuntimeError) as exc:
        return ProvenanceCheck(source.source_id, False, (f"artifact read failed: {exc}",))
    return verify_snapshot_content(source, content)
