"""Research bundle assembly and deterministic serialization."""
from __future__ import annotations

from dataclasses import dataclass

from engine.artifact_store import canonicalize_to_bytes
from engine.domain import Experiment, ResearchResult
from engine.evidence import EvidenceGraph
from engine.verifier import VerificationReport, verify_research_result


@dataclass(frozen=True, slots=True)
class ResearchBundle:
    result: ResearchResult
    graph: EvidenceGraph
    experiments: tuple[Experiment, ...]

    def to_dict(self) -> dict:
        return {
            "schema": "FRONTIER-RESEARCH-BUNDLE-1",
            "result": self.result.to_dict(),
            "evidence_graph": self.graph.to_dict(),
            "experiments": [item.to_dict() for item in sorted(
                self.experiments, key=lambda item: item.experiment_id
            )],
        }

    def canonical_bytes(self) -> bytes:
        return canonicalize_to_bytes(self.to_dict())

    def verify(self, artifact_store=None) -> VerificationReport:
        report = verify_research_result(self.result, self.graph, artifact_store)
        experiment_ids = {item.experiment_id for item in self.experiments}
        missing = sorted(set(self.result.experiment_ids) - experiment_ids)
        if not missing:
            return report
        errors = tuple(sorted(set(report.errors) | {
            f"result references missing experiment {item}" for item in missing
        }))
        return VerificationReport("FAIL", errors, report.warnings,
                                  report.checked_sources, report.checked_claims,
                                  report.checked_links)
