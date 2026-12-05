"""In-memory evidence graph with explicit referential-integrity invariants."""
from __future__ import annotations

from dataclasses import dataclass, field

from engine.domain import Claim, EvidenceLink, EvidenceRelation, SourceSnapshot


@dataclass
class EvidenceGraph:
    sources: dict[str, SourceSnapshot] = field(default_factory=dict)
    claims: dict[str, Claim] = field(default_factory=dict)
    links: dict[str, EvidenceLink] = field(default_factory=dict)

    def add_source(self, source: SourceSnapshot) -> None:
        self._insert(self.sources, source.source_id, source, "source")

    def add_claim(self, claim: Claim) -> None:
        self._insert(self.claims, claim.claim_id, claim, "claim")

    def add_link(self, link: EvidenceLink) -> None:
        if link.claim_id not in self.claims:
            raise ValueError("evidence link references an unknown claim")
        if link.source_id not in self.sources:
            raise ValueError("evidence link references an unknown source")
        self._insert(self.links, link.link_id, link, "evidence link")

    @staticmethod
    def _insert(mapping: dict, key: str, value: object, label: str) -> None:
        existing = mapping.get(key)
        if existing is not None and existing != value:
            raise ValueError(f"{label} ID collision with different content")
        mapping[key] = value

    def links_for_claim(self, claim_id: str) -> tuple[EvidenceLink, ...]:
        if claim_id not in self.claims:
            raise KeyError(claim_id)
        return tuple(sorted(
            (link for link in self.links.values() if link.claim_id == claim_id),
            key=lambda item: item.link_id,
        ))

    def validate(self) -> tuple[str, ...]:
        errors: list[str] = []
        for link in self.links.values():
            if link.claim_id not in self.claims:
                errors.append(f"link {link.link_id} has missing claim")
            if link.source_id not in self.sources:
                errors.append(f"link {link.link_id} has missing source")
        for claim_id in self.claims:
            if not any(link.claim_id == claim_id for link in self.links.values()):
                errors.append(f"claim {claim_id} has no evidence links")
        return tuple(sorted(errors))

    def claim_status(self, claim_id: str) -> str:
        links = self.links_for_claim(claim_id)
        supports = any(link.relation is EvidenceRelation.SUPPORTS for link in links)
        contradicts = any(link.relation is EvidenceRelation.CONTRADICTS for link in links)
        if supports and contradicts:
            return "CONTESTED"
        if supports:
            return "SUPPORTED"
        if contradicts:
            return "CONTRADICTED"
        return "UNASSESSED"

    def to_dict(self) -> dict:
        return {
            "schema": "FRONTIER-EVIDENCE-GRAPH-1",
            "sources": [self.sources[key].to_dict() for key in sorted(self.sources)],
            "claims": [self.claims[key].to_dict() for key in sorted(self.claims)],
            "links": [self.links[key].to_dict() for key in sorted(self.links)],
        }
