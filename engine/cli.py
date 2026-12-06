"""Command-line entry point for executing a structured Lane L research job."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from engine.artifact_store import ContentAddressedArtifactStore, parse_json_strict
from engine.core import (
    ClaimDraft, EvidenceDraft, ExperimentDraft, ResearchDraft,
    ResearchIntelligenceCore, ResearchRequest, SourceMaterial,
)
from engine.domain import EvidenceRelation
from engine.graph_memory import GraphMemory


class InlineDraftProvider:
    """Loads an explicit, human- or agent-authored draft; performs no fake search."""

    def __init__(self, draft: ResearchDraft):
        self._draft = draft

    def research(self, request: ResearchRequest) -> ResearchDraft:
        return self._draft


def load_job(path: Path) -> tuple[ResearchRequest, ResearchDraft]:
    raw = parse_json_strict(path.read_bytes())
    if not isinstance(raw, dict) or raw.get("schema") != "FRONTIER-RESEARCH-JOB-1":
        raise ValueError("unsupported research job schema")
    request_data = raw["request"]
    request = ResearchRequest(**request_data)
    draft_data = raw["draft"]
    sources = tuple(SourceMaterial(**item) for item in draft_data["sources"])
    claims = tuple(
        ClaimDraft(
            statement=item["statement"],
            evidence=tuple(EvidenceDraft(
                source_index=evidence["source_index"],
                relation=EvidenceRelation(evidence["relation"]),
                locator=evidence["locator"],
                rationale=evidence["rationale"],
            ) for evidence in item["evidence"]),
        ) for item in draft_data["claims"]
    )
    experiments = tuple(ExperimentDraft(
        name=item["name"], protocol=item["protocol"],
        source_indices=tuple(item["source_indices"]),
        environment=item["environment"], started_at=item["started_at"],
        completed_at=item.get("completed_at"),
    ) for item in draft_data.get("experiments", []))
    draft = ResearchDraft(
        title=draft_data["title"], summary=draft_data["summary"],
        sources=sources, claims=claims, experiments=experiments,
        limitations=tuple(draft_data.get("limitations", [])),
    )
    return request, draft


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a FRONTIER Lane L research job")
    parser.add_argument("job", type=Path, help="JSON file following FRONTIER-RESEARCH-JOB-1")
    parser.add_argument("--store", type=Path, default=Path(".frontier-artifacts"))
    parser.add_argument("--output", type=Path, default=Path("research-execution.json"))
    parser.add_argument("--graph-db", type=Path, default=Path(".frontier-graph.sqlite3"))
    args = parser.parse_args(argv)

    try:
        request, draft = load_job(args.job)
        with ContentAddressedArtifactStore(args.store) as store, GraphMemory(args.graph_db) as graph_memory:
            execution = ResearchIntelligenceCore(store, graph_memory=graph_memory).run(
                request, InlineDraftProvider(draft)
            )
        encoded = json.dumps(execution.to_dict(), ensure_ascii=False, indent=2) + "\n"
        args.output.write_text(encoded, encoding="utf-8")
        print(encoded, end="")
        return 0
    except Exception as exc:
        print(f"research execution failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
