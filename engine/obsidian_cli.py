"""Command-line interface for syncing an Obsidian vault with Research Core."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from engine.graph_memory import GraphMemory
from engine.obsidian_vault import ObsidianVault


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
    args = parser.parse_args(argv)

    with GraphMemory(args.graph_db) as memory:
        vault = ObsidianVault(args.vault, memory)
        if args.command == "sync":
            report = vault.sync()
            chain_errors = memory.verify_event_chain()
            print(json.dumps({
                "scanned": report.scanned,
                "changed_versions": report.changed_versions,
                "resolved_links": report.resolved_links,
                "unresolved_links": report.unresolved_links,
                "deleted_notes": report.deleted_notes,
                "event_chain_errors": list(chain_errors),
            }, ensure_ascii=False, indent=2))
            return 3 if chain_errors else 0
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
