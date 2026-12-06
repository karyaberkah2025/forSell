"""Command-line interface for syncing an Obsidian vault with Research Core."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from engine.graph_memory import GraphMemory
from engine.obsidian_vault import ObsidianVault


def _bounded_excerpt(value, max_chars: int = 4000, depth: int = 0):
    if depth >= 5:
        return "[nested content omitted]"
    if type(value) is str:
        return value if len(value) <= max_chars else value[:max_chars] + " …[truncated]"
    if type(value) is dict:
        return {key: _bounded_excerpt(item, max_chars, depth + 1)
                for key, item in list(value.items())[:32]}
    if type(value) is list:
        return [_bounded_excerpt(item, max_chars, depth + 1) for item in value[:32]]
    if value is None or type(value) in (bool, int, float):
        return value
    return str(value)[:max_chars]


def _registry_policy_failure(
    statuses: list[str], mode: str, verification_requested: bool
) -> bool:
    """Apply explicit strict/permissive/offline policy to registry outcomes."""
    if mode not in {"strict", "permissive", "offline"}:
        raise ValueError("unknown DOI verification mode")
    definitive_failures = {
        "invalid_doi_format", "doi_not_registered", "registry_doi_mismatch",
        "publisher_mismatch",
    }
    if any(status in definitive_failures for status in statuses):
        return True
    if verification_requested and mode == "strict":
        return any(status != "registry_match" for status in statuses)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Index an Obsidian Markdown vault in Graph Memory")
    parser.add_argument("--vault", required=True, type=Path, help="Obsidian vault directory")
    parser.add_argument("--graph-db", required=True, type=Path, help="Persistent Graph Memory SQLite database")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sync", help="Scan Markdown notes and reconcile graph nodes/links")
    canvas = commands.add_parser("export-canvas", help="Export the current vault links as JSON Canvas 1.0")
    canvas.add_argument("destination", type=Path, help="Output .canvas path inside the vault")
    backlinks = commands.add_parser("backlinks", help="List current backlinks for a note")
    backlinks.add_argument("note", help="Vault-relative Markdown path")
    search = commands.add_parser("search", help="Search stored knowledge and expand graph context")
    search.add_argument("query", nargs="+", help="Natural-language search terms")
    search.add_argument("--limit", type=int, default=10, choices=range(1, 101), help="Maximum ranked matches")
    search.add_argument("--depth", type=int, default=1, choices=range(0, 6), help="Graph expansion depth (0-5)")
    validate = commands.add_parser("validate", help="Audit evidence, source provenance, recency and replication records")
    validate.add_argument("--max-source-age-days", type=int, default=3650, help="Age threshold for publication recency")
    validate.add_argument("--as-of", help="Timezone-aware ISO-8601 timestamp for deterministic audits")
    validate.add_argument("--verify-doi", action="store_true", help="Verify DOI registration metadata with Crossref")
    validate.add_argument(
        "--doi-verification-mode", choices=("strict", "permissive", "offline"),
        default="strict",
        help="strict fails when registry verification is incomplete; permissive only fails on definitive mismatches; offline skips registry access",
    )
    args = parser.parse_args(argv)

    with GraphMemory(args.graph_db) as memory:
        vault = ObsidianVault(args.vault, memory)
        if args.command == "sync":
            report = vault.sync()
            chain_errors = memory.verify_event_chain()
            projection_errors = memory.verify_projection()
            print(json.dumps({
                "scanned": report.scanned,
                "changed_versions": report.changed_versions,
                "resolved_links": report.resolved_links,
                "unresolved_links": report.unresolved_links,
                "deleted_notes": report.deleted_notes,
                "event_chain_errors": list(chain_errors),
                "projection_errors": list(projection_errors),
            }, ensure_ascii=False, indent=2))
            return 3 if chain_errors or projection_errors else 0
        if args.command == "export-canvas":
            vault.scan()
            path = vault.export_canvas(args.destination)
            print(json.dumps({"canvas_path": path.relative_to(vault.root).as_posix()},
                             ensure_ascii=False))
            return 0
        if args.command == "backlinks":
            entries = vault.backlinks(args.note)
            print(json.dumps([
                {"source_path": source_path, "relation": edge.relation,
                 "subpath": edge.properties.get("subpath")}
                for source_path, edge in entries
            ], ensure_ascii=False, indent=2))
            return 0
        if args.command == "validate":
            from engine.source_verification import CrossrefDOIVerifier
            verify_doi = args.verify_doi and args.doi_verification_mode != "offline"
            report = memory.validate_knowledge(
                persist=True, max_source_age_days=args.max_source_age_days,
                as_of=args.as_of,
                source_verifier=CrossrefDOIVerifier() if verify_doi else None,
            )
            report["doi_verification_policy"] = (
                args.doi_verification_mode if args.verify_doi else "not_requested"
            )
            registry_statuses = [
                source.get("registry_verification", {}).get("status", "not_checked")
                for source in report["sources"]
            ]
            registry_policy_failure = _registry_policy_failure(
                registry_statuses, args.doi_verification_mode, verify_doi
            )
            report["summary"]["registry_unverified_source_count"] = sum(
                status != "registry_match" for status in registry_statuses
            ) if verify_doi else 0
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 3 if (
                report["summary"]["event_chain_error_count"]
                or report["summary"].get("projection_error_count", 0)
                or report["summary"]["integrity_issue_count"]
                or report["summary"]["invalid_provenance"]
                or report["summary"]["invalid_sources"]
                or registry_policy_failure
            ) else 0
        if args.command == "search":
            query = " ".join(args.query)
            nodes = vault.retrieve_knowledge(
                query, limit=args.limit, max_depth=args.depth
            )
            print(json.dumps({
                "query": query,
                "results": [{
                    "node_id": node.node_id,
                    "node_type": node.node_type,
                    "version": node.version,
                    "created_at": node.created_at,
                    "content": _bounded_excerpt(node.content),
                    "relations": [{
                        "edge_id": edge.edge_id,
                        "source_id": edge.source_id,
                        "target_id": edge.target_id,
                        "relation": edge.relation,
                        "properties": _bounded_excerpt(edge.properties),
                    } for edge in memory.neighbors(node.node_id)],
                } for node in nodes],
            }, ensure_ascii=False, indent=2))
            return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
