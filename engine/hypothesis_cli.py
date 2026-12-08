"""CLI for real provider-backed, iterative Research Core hypothesis investigations.

Example:
  python -m engine.hypothesis_cli question.json --artifact-dir ./research-workspace

Credentials are read from provider-specific environment variables. Ollama local inference
uses no cloud API key. No API keys are accepted in the question file.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from engine.artifact_store import ContentAddressedArtifactStore, parse_json_strict
from engine.core import ResearchIntelligenceCore
from engine.hypothesis_engine import HypothesisResearchRequest


_MAX_REQUEST_BYTES = 64 * 1024


def load_request_bytes(raw_bytes: bytes) -> tuple[HypothesisResearchRequest, int]:
    if type(raw_bytes) is not bytes:
        raise TypeError("hypothesis request payload must be bytes")
    if len(raw_bytes) > _MAX_REQUEST_BYTES:
        raise ValueError("hypothesis research request exceeds 64 KiB")
    payload = parse_json_strict(raw_bytes)
    allowed = {"schema", "question", "scope", "author", "created_at", "max_iterations", "polynomial_conjecture"}
    if (type(payload) is not dict
            or payload.get("schema") != "FORESELL-HYPOTHESIS-REQUEST-1"
            or set(payload) - allowed):
        raise ValueError("unsupported or malformed FORESELL-HYPOTHESIS-REQUEST-1 request")
    if "question" not in payload or "scope" not in payload:
        raise ValueError("hypothesis request requires question and scope")
    maximum = payload.get("max_iterations", 3)
    if type(maximum) is not int or not 1 <= maximum <= 8:
        raise ValueError("max_iterations must be an integer in [1, 8]")
    request = HypothesisResearchRequest(
        question=payload["question"],
        scope=payload["scope"],
        author=payload.get("author", "forSell Research Core"),
        created_at=payload.get("created_at", ""),
        polynomial_conjecture=payload.get("polynomial_conjecture"),
    )
    return request, maximum


def load_request(path: Path) -> tuple[HypothesisResearchRequest, int]:
    if not isinstance(path, Path):
        raise TypeError("request path must be a Path")
    if str(path) == "-":
        raw_bytes = sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1)
    else:
        raw_bytes = path.read_bytes()
    return load_request_bytes(raw_bytes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run provider-backed hypothesis research with immutable artifacts and Graph Memory"
    )
    parser.add_argument("request", type=Path, help="FORESELL-HYPOTHESIS-REQUEST-1 JSON file")
    parser.add_argument("--artifact-dir", required=True, type=Path,
                        help="persistent content-addressed Research Core workspace")
    parser.add_argument("--obsidian-vault", type=Path,
                        help="Obsidian vault directory; defaults to FORESELL_OBSIDIAN_VAULT_DIR or <artifact-dir>/obsidian-vault")
    parser.add_argument("--provider", choices=("openai", "anthropic", "deepseek", "gemini", "qwen", "grok", "ollama", "ensemble"),
                        help="reasoning provider or local Ollama; defaults to FORESELL_REASONING_PROVIDER")
    parser.add_argument("--model", help="provider model ID; defaults to provider environment")
    parser.add_argument("--max-iterations", type=int,
                        help="override max_iterations from the request file")
    parser.add_argument("--no-literature", action="store_true",
                        help="disable all automatic literature acquisition")
    args = parser.parse_args(argv)
    if args.provider == "ensemble" and args.model is not None:
        parser.error("--model cannot be used with ensemble; configure each provider model in its environment variable")

    try:
        request, file_iterations = load_request(args.request)
        max_iterations = args.max_iterations if args.max_iterations is not None else file_iterations
        if type(max_iterations) is not int or not 1 <= max_iterations <= 8:
            raise ValueError("max-iterations must be in [1, 8]")
        with ContentAddressedArtifactStore(args.artifact_dir) as store:
            with ResearchIntelligenceCore(store) as core:
                configured_vault = args.obsidian_vault or os.environ.get(
                    "FORESELL_OBSIDIAN_VAULT_DIR"
                )
                vault_root = (
                    Path(configured_vault).expanduser()
                    if configured_vault else args.artifact_dir / "obsidian-vault"
                )
                vault_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                core.attach_obsidian_vault(vault_root)
                result = core.run_hypothesis_research_from_environment(
                    request,
                    provider_name=args.provider,
                    model=args.model,
                    max_iterations=max_iterations,
                    acquire_literature=not args.no_literature,
                )
                report: dict[str, Any] = result.to_dict()
                polynomial_request = request.polynomial_conjecture
                if polynomial_request is not None:
                    report["mathematical_research"] = core.research_polynomial_conjecture(
                        polynomial_request.name,
                        polynomial_request.training_examples,
                        polynomial_request.validation_examples,
                        polynomial_request.specification,
                        config=polynomial_request.config,
                        max_iterations=polynomial_request.max_iterations,
                        max_counterexample_evaluations=(
                            polynomial_request.max_counterexample_evaluations
                        ),
                        related_hypothesis_run_node_id="research-run:" + result.run_id,
                        related_hypothesis_artifact_id=result.artifact_id,
                    )
                report["workspace_graph_nodes"] = len(core.graph_memory.list_nodes(limit=100_000))
                report["graph_event_chain_valid"] = core.graph_memory.verify_event_chain() == ()
                report["graph_projection_valid"] = core.graph_memory.verify_projection() == ()
                print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except Exception as exc:
        print(
            json.dumps({
                "status": "failed",
                "error_type": type(exc).__name__,
                "message": str(exc)[:2_000],
            }, ensure_ascii=False),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
