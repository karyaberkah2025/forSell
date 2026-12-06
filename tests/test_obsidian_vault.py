from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.graph_memory import GraphMemory
from engine.obsidian_vault import ObsidianVault, VaultError, parse_note, validate_canvas


class ObsidianVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "vault"
        self.root.mkdir()
        self.memory = GraphMemory(Path(self.temp.name) / "graph.sqlite3")
        (self.root / "A.md").write_text(
            '---\ntitle: "Alpha Note"\ntags:\n  - research\n  - agentic-ai\nstatus: active\n---\n'
            '#alpha This links to [[B|Bee]] and embeds ![[C#Methods]].\n\n'
            '```md\n[[Not A Link]] #not-a-tag\n```\n'
            '`[[Also Not A Link]]` #nested/topic\n',
            encoding="utf-8",
        )
        (self.root / "B.md").write_text("# Beta\n\nA destination note.\n", encoding="utf-8")
        (self.root / "C.md").write_text("# Gamma\n\n## Methods\n\nEvidence.\n", encoding="utf-8")
        (self.vault := ObsidianVault(self.root, self.memory))

    def tearDown(self):
        self.memory.close()
        self.temp.cleanup()

    def test_parse_note_extracts_frontmatter_tags_wikilinks_and_embeds(self):
        note = parse_note("A.md", (self.root / "A.md").read_text(encoding="utf-8"))
        self.assertEqual(note.title, "Alpha Note")
        self.assertEqual(note.frontmatter["status"], "active")
        self.assertEqual(set(note.tags), {"research", "agentic-ai", "alpha", "nested/topic"})
        self.assertEqual(
            [(link.target, link.subpath, link.alias, link.embed) for link in note.links],
            [("B", None, "Bee", False), ("C", "#Methods", None, True)],
        )

    def test_sync_creates_durable_note_graph_and_current_backlinks(self):
        report = self.vault.sync()
        self.assertEqual((report.scanned, report.changed_versions), (3, 3))
        self.assertEqual((report.resolved_links, report.unresolved_links), (2, 1))
        self.assertEqual([path for path, _ in self.vault.backlinks("B.md")], ["A.md"])
        self.assertEqual([path for path, _ in self.vault.backlinks("C.md")], ["A.md"])
        self.assertEqual(self.memory.verify_event_chain(), ())

        repeated = self.vault.sync()
        self.assertEqual(repeated.changed_versions, 0)
        self.assertEqual(repeated.resolved_links, 2)
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_changed_note_versions_do_not_leave_stale_backlinks(self):
        self.vault.sync()
        (self.root / "A.md").write_text(
            '---\ntitle: "Alpha Note"\n---\nNow only [[C]].\n',
            encoding="utf-8",
        )
        report = self.vault.sync()
        self.assertEqual(report.changed_versions, 1)
        self.assertEqual(self.vault.backlinks("B.md"), ())
        self.assertEqual([path for path, _ in self.vault.backlinks("C.md")], ["A.md"])
        self.assertEqual(len(self.memory.history(self.vault._note_id("A.md"))), 2)

    def test_deleted_note_is_tombstoned_without_erasing_history(self):
        self.vault.sync()
        (self.root / "B.md").unlink()
        report = self.vault.sync()
        self.assertEqual(report.deleted_notes, 1)
        self.assertEqual(self.vault.backlinks("B.md"), ())
        deleted = self.memory.get_node(self.vault._note_id("B.md"))
        self.assertTrue(deleted.content["deleted"])
        self.assertGreaterEqual(len(self.memory.history(deleted.node_id)), 2)

    def test_json_canvas_export_is_spec_valid_and_edges_resolve(self):
        self.vault.scan()
        path = self.vault.export_canvas("exports/research.canvas")
        canvas = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(validate_canvas(canvas), ())
        self.assertEqual(len(canvas["nodes"]), 3)
        self.assertEqual(len(canvas["edges"]), 2)
        ids = {node["id"] for node in canvas["nodes"]}
        self.assertTrue(all(edge["fromNode"] in ids and edge["toNode"] in ids
                            for edge in canvas["edges"]))

    def test_canvas_validator_rejects_duplicate_ids_and_dangling_edges(self):
        invalid = {
            "nodes": [
                {"id": "same", "type": "text", "x": 0, "y": 0,
                 "width": 100, "height": 100, "text": "one"},
                {"id": "same", "type": "text", "x": 0, "y": 0,
                 "width": 100, "height": 100, "text": "two"},
            ],
            "edges": [{"id": "edge", "fromNode": "same", "toNode": "missing"}],
        }
        errors = validate_canvas(invalid)
        self.assertTrue(any("duplicate node id" in item for item in errors))
        self.assertTrue(any("missing node" in item for item in errors))

    def test_path_escape_and_invalid_frontmatter_are_rejected(self):
        with self.assertRaises(VaultError):
            self.vault._safe_path("../outside.md")
        with self.assertRaises(VaultError):
            parse_note("broken.md", "---\ntitle: x\n# no closing delimiter\n")

    def test_hidden_obsidian_configuration_and_non_markdown_files_are_ignored(self):
        (self.root / ".obsidian").mkdir()
        (self.root / ".obsidian" / "settings.md").write_text("private config", encoding="utf-8")
        (self.root / "attachment.pdf").write_bytes(b"%PDF")
        notes = self.vault.scan()
        self.assertEqual({note.path for note in notes}, {"A.md", "B.md", "C.md"})


if __name__ == "__main__":
    unittest.main()
