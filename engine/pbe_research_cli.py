"""Execute PBE through Research Core and persist artifact, graph, and optional vault note."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from engine.artifact_store import ContentAddressedArtifactStore, parse_json_strict
from engine.core import ResearchIntelligenceCore
from engine.graph_memory import GraphMemory
from engine.obsidian_vault import ObsidianVault
from engine.pbe_cli import load_spec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run PBE as a Research Core operation")
    parser.add_argument("spec", type=Path, help="FRONTIER-PBE-SPEC-1 JSON input")
    parser.add_argument("--store", required=True, type=Path, help="Content-addressed artifact store")
    parser.add_argument("--graph-db", required=True, type=Path, help="Persistent Graph Memory database")
    parser.add_argument("--vault", type=Path, help="Optional Obsidian-compatible Markdown vault")
    args = parser.parse_args(argv)
    try:
        raw = parse_json_strict(args.spec.read_bytes())
        if type(raw) is not dict:
            raise ValueError("PBE specification root must be an object")
        training, validation, config = load_spec(args.spec)
        name = raw.get("name", "PBE synthesis")
        related_id = raw.get("related_research_result_id")
        with ContentAddressedArtifactStore(args.store) as store, GraphMemory(args.graph_db) as memory:
            vault = ObsidianVault(args.vault, memory) if args.vault else None
            core = ResearchIntelligenceCore(
                store, graph_memory=memory, obsidian_vault=vault
            )
            execution = core.synthesize_program(
                name, training, validation, config,
                related_research_result_id=related_id,
            )
            output = execution.to_dict()
            if execution.result.program is not None:
                from engine.pbe import render
                output["rendered_program"] = render(execution.result.program)
            else:
                output["rendered_program"] = None
            print(json.dumps(output, ensure_ascii=False, indent=2))
            return 0 if execution.result.verified else 2
    except Exception as exc:
        print(f"Research Core PBE failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
