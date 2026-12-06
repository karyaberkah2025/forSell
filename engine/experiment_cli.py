"""Command-line entry point for real computational experiment execution.

Example:
  python -m engine.experiment_cli spec.json --artifact-dir ./research-artifacts
  python -m engine.experiment_cli spec.json --artifact-dir ./research-artifacts --graph-db ./graph.sqlite3

The JSON spec declares data and a registered method. It cannot contain Python,
shell commands, dynamic imports, or executable source.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes, parse_json_strict
from engine.experiment_runner import (
    ArtifactReference,
    ExperimentRequest,
    ExperimentRunner,
    experiment_result_to_json,
)
from engine.graph_memory import GraphMemory


def load_spec(path: Path) -> dict[str, Any]:
    if not isinstance(path, Path):
        raise TypeError("spec path must be a Path")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise ValueError("experiment specification exceeds 10 MiB")
    raw = parse_json_strict(raw_bytes)
    if type(raw) is not dict or raw.get("schema") != "FORESELL-EXPERIMENT-SPEC-1":
        raise ValueError("unsupported experiment specification schema")
    allowed = {
        "schema", "name", "method", "inputs", "parameters",
        "seed", "claim_ids", "replication_of",
    }
    if set(raw) - allowed:
        raise ValueError("experiment specification contains unsupported top-level fields")
    if type(raw.get("inputs")) is not list or not raw["inputs"]:
        raise ValueError("inputs must be a non-empty list of JSON values")
    return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute a bounded computational experiment using registered Research Core methods"
    )
    parser.add_argument("spec", nargs="?", type=Path,
                        help="FORESELL-EXPERIMENT-SPEC-1 JSON file")
    parser.add_argument("--artifact-dir", required=True, type=Path,
                        help="private content-addressed artifact directory")
    parser.add_argument("--graph-db", type=Path,
                        help="Graph Memory SQLite database (default: <artifact-dir>/graph-memory.sqlite3)")
    parser.add_argument("--no-graph-memory", action="store_true",
                        help="disable persistent Graph Memory explicitly; artifacts and receipts still persist")
    parser.add_argument("--list-methods", action="store_true",
                        help="list built-in methods and exit without executing the spec")
    args = parser.parse_args(argv)
    memory = None
    try:
        with ContentAddressedArtifactStore(args.artifact_dir) as store:
            if args.list_methods:
                runner = ExperimentRunner(store)
                print(json.dumps({"methods": list(runner.methods())}, indent=2))
                return 0
            if args.spec is None:
                raise ValueError("an experiment spec file is required unless --list-methods is used")
            raw = load_spec(args.spec)
            references = tuple(
                ArtifactReference("experiment.input", store.put("experiment.input", canonicalize_to_bytes(item)))
                for item in raw["inputs"]
            )
            request = ExperimentRequest(
                name=raw.get("name"),
                method=raw.get("method"),
                inputs=references,
                parameters=raw.get("parameters", {}),
                seed=raw.get("seed"),
                claim_ids=tuple(raw.get("claim_ids", ())),
                replication_of=raw.get("replication_of"),
            )
            if not args.no_graph_memory:
                graph_path = args.graph_db or (store.storage_dir / "graph-memory.sqlite3")
                memory = GraphMemory(graph_path)
            runner = ExperimentRunner(store, memory)
            execution = runner.run(request)
            report = execution.to_dict()
            report["input_artifacts"] = [
                {"artifact_kind": item.artifact_kind, "artifact_id": item.artifact_id}
                for item in references
            ]
            if execution.result_artifact_id is not None:
                json_result = experiment_result_to_json(execution.result)
                result_json = json.dumps(
                    json_result, ensure_ascii=False, allow_nan=False, separators=(",", ":")
                )
                if len(result_json.encode("utf-8")) <= 256 * 1024:
                    report["result"] = json_result
                else:
                    report["result_omitted"] = (
                        "result exceeds 256 KiB; retrieve it by result_artifact_id "
                        "from the content-addressed artifact store"
                    )
            print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
            return 0 if execution.status == "succeeded" else 2
    except Exception as exc:
        print(f"Experiment execution failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        if memory is not None:
            memory.close()


if __name__ == "__main__":
    raise SystemExit(main())
