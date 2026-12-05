"""Independent validation of Lane L research bundles.

A successful verdict means structural and integrity checks passed. It does not
prove that a source is truthful, that an inference is logically valid, or that
a scientific hypothesis is correct.
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.domain import ResearchResult, SourceSnapshot
from engine.evidence import EvidenceGraph
from engine.provenance import verify_artifact_reference


@dataclass(frozen=True, slots=True)
class VerificationReport:
    verdict: str
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    checked_sources: int
    checked_claims: int
    checked_links: int

    @property
    def valid(self) -> bool:
        return self.verdict == "PASS"

    def to_dict(self) -> dict:
        return {"schema": "FRONTIER-LANE-L-VERIFICATION-1",
                "verdict": self.verdict, "errors": list(self.errors),
                "warnings": list(self.warnings),
                "checked_sources": self.checked_sources,
                "checked_claims": self.checked_claims,
                "checked_links": self.checked_links}


def verify_research_result(result: ResearchResult, graph: EvidenceGraph,
                           artifact_store=None) -> VerificationReport:
    errors = list(graph.validate())
    warnings: list[str] = []

    for claim_id in result.claim_ids:
        if claim_id not in graph.claims:
            errors.append(f"result references missing claim {claim_id}")
        elif graph.claim_status(claim_id) in ("CONTRADICTED", "CONTESTED"):
            warnings.append(
                f"claim {claim_id} status is {graph.claim_status(claim_id)}"
            )

    for source_id in result.source_ids:
        if source_id not in graph.sources:
            errors.append(f"result references missing source {source_id}")

    for link in graph.links.values():
        if link.source_id not in result.source_ids:
            warnings.append(f"evidence link {link.link_id} source is outside result source set")

    if artifact_store is not None:
        for source in graph.sources.values():
            check = verify_artifact_reference(source, artifact_store)
            if not check.valid:
                errors.extend(check.errors)

    errors = sorted(set(errors))
    warnings = sorted(set(warnings))
    return VerificationReport(
        "PASS" if not errors else "FAIL", tuple(errors), tuple(warnings),
        len(graph.sources), len(graph.claims), len(graph.links),
    )
