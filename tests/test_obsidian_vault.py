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
            '#alpha This links to [[B|Bee]], embeds ![[C#Methods]], and references [[Missing]].\n\n'
            '```md\n[[Not A Link]] #not-a-tag\n```\n'
            '`[[Also Not A Link]]` #nested/topic\n',
            encoding="utf-8",
        )
        (self.root / "B.md").write_text("# Beta\n\nA destination note.\n", encoding="utf-8")
        (self.root / "C.md").write_text("# Gamma\n\n## Methods\n\nEvidence.\n", encoding="utf-8")
        self.vault = ObsidianVault(self.root, self.memory)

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
            [("B", None, "Bee", False), ("C", "#Methods", None, True),
             ("Missing", None, None, False)],
        )

    def test_inline_quoted_frontmatter_list_preserves_commas_and_spaces(self):
        note = parse_note(
            "metadata.md",
            '---\ntags: ["deep topic", "one,two", plain]\n---\nBody\n',
        )
        self.assertEqual(note.tags, ("deep topic", "one,two", "plain"))

    def test_vault_sync_rolls_back_all_graph_changes_on_edge_failure(self):
        original = self.memory.append_edge
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("injected vault edge failure")
            return original(*args, **kwargs)

        self.memory.append_edge = fail_second
        try:
            with self.assertRaisesRegex(RuntimeError, "injected vault edge failure"):
                self.vault.sync()
        finally:
            self.memory.append_edge = original
        self.assertEqual(self.memory.list_nodes(), ())
        self.assertEqual(self.memory.verify_event_chain(), ())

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

    def test_vault_search_returns_current_note_body_and_survives_restart(self):
        self.vault.sync()
        matches = self.vault.search_notes("destination note")
        self.assertEqual([item.content["path"] for item in matches], ["B.md"])
        (self.root / "B.md").write_text(
            "# Beta\n\nRevised destination knowledge.\n", encoding="utf-8"
        )
        self.vault.sync()
        self.assertEqual(self.vault.search_notes("destination note"), ())
        self.assertEqual(
            [item.content["path"] for item in self.vault.search_notes("revised destination")],
            ["B.md"],
        )
        self.memory.close()
        self.memory = GraphMemory(Path(self.temp.name) / "graph.sqlite3")
        reopened_vault = ObsidianVault(self.root, self.memory)
        self.assertEqual(
            [item.content["path"] for item in reopened_vault.search_notes("revised destination")],
            ["B.md"],
        )
        (self.root / "B.md").unlink()
        reopened_vault.sync()
        self.assertEqual(reopened_vault.search_notes("revised destination"), ())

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

    def test_superseded_note_content_leaves_search_index_but_remains_in_history(self):
        self.vault.sync()
        pointer_id = self.vault._note_id("B.md")
        old_version_id = self.memory.get_node(pointer_id).content["current_version_node_id"]
        self.assertEqual(
            len(self.memory.search_nodes("destination note", node_type="obsidian_note_version")),
            1,
        )
        (self.root / "B.md").write_text(
            "# Beta\n\nRevised knowledge about enzymes.\n", encoding="utf-8"
        )
        self.vault.sync()
        current_version_id = self.memory.get_node(pointer_id).content["current_version_node_id"]
        self.assertNotEqual(old_version_id, current_version_id)
        current_version = self.memory.get_node(current_version_id)
        self.assertIn("Revised", current_version.content["body"])
        self.assertEqual(current_version.node_type, "obsidian_note_version")
        fts_row = self.memory._db.execute(
            "SELECT rowid,node_id,version,node_type,content FROM graph_node_fts WHERE node_id=?",
            (current_version_id,),
        ).fetchone()
        self.assertIsNotNone(fts_row)
        self.assertIn("Revised", fts_row["content"])
        self.assertTrue(self.memory._fts_available)
        direct_fts = self.memory._db.execute(
            "SELECT node_id FROM graph_node_fts WHERE graph_node_fts MATCH ?",
            ('"revised"',),
        ).fetchall()
        self.assertIn(current_version_id, [row["node_id"] for row in direct_fts])
        self.assertTrue(self.memory.search_nodes(
            "revised", node_type="obsidian_note_version"
        ))
        self.assertTrue(self.memory.search_nodes(
            "knowledge", node_type="obsidian_note_version"
        ))
        self.assertEqual(
            self.memory.search_nodes("destination note", node_type="obsidian_note_version"),
            (),
        )
        history = self.memory.history(old_version_id)
        self.assertIn("A destination note.", history[0].content["body"])
        self.assertTrue(history[-1].content["superseded"])
        self.assertEqual(history[-1].content["superseded_by"], current_version_id)
        self.assertTrue(any(
            edge.relation == "SUPERSEDES"
            for edge in self.memory.neighbors(current_version_id)
        ))
        self.assertEqual(
            [item.content["path"] for item in self.vault.search_notes("revised knowledge")],
            ["B.md"],
        )

    def test_link_resolution_changes_create_new_graph_version_and_remove_old_backlink(self):
        (self.root / "A.md").write_text("See [[Topic]].\n", encoding="utf-8")
        (self.root / "Topic.md").write_text("Root topic.\n", encoding="utf-8")
        (self.root / "Folder").mkdir()
        (self.root / "Folder" / "Topic.md").write_text("Folder topic.\n", encoding="utf-8")
        self.vault.sync()
        self.assertEqual([path for path, _ in self.vault.backlinks("Topic.md")], ["A.md"])

        (self.root / "Topic.md").unlink()
        report = self.vault.sync()
        self.assertEqual(report.changed_versions, 1)
        self.assertEqual(self.vault.backlinks("Topic.md"), ())
        self.assertEqual(
            [path for path, _ in self.vault.backlinks("Folder/Topic.md")], ["A.md"]
        )

    def test_deleted_note_is_tombstoned_without_erasing_history(self):
        self.vault.sync()
        (self.root / "B.md").unlink()
        report = self.vault.sync()
        self.assertEqual(report.deleted_notes, 1)
        self.assertEqual(self.vault.backlinks("B.md"), ())
        deleted = self.memory.get_node(self.vault._note_id("B.md"))
        self.assertTrue(deleted.content["deleted"])
        self.assertGreaterEqual(len(self.memory.history(deleted.node_id)), 2)

    def test_recreated_note_restores_current_version_after_tombstone(self):
        self.vault.sync()
        (self.root / "B.md").unlink()
        self.vault.sync()
        (self.root / "B.md").write_text("# Beta\n\nA destination note.\n", encoding="utf-8")
        report = self.vault.sync()
        self.assertEqual(report.changed_versions, 2)
        self.assertFalse(self.memory.get_node(self.vault._note_id("B.md")).content["deleted"])
        self.assertEqual([path for path, _ in self.vault.backlinks("B.md")], ["A.md"])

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

    def test_dotted_note_names_resolve_as_markdown_wikilinks(self):
        (self.root / "A.md").write_text("See [[research.v2]].\n", encoding="utf-8")
        (self.root / "research.v2.md").write_text("# Version two\n", encoding="utf-8")
        report = self.vault.sync()
        self.assertEqual(report.resolved_links, 1)
        self.assertEqual([path for path, _ in self.vault.backlinks("research.v2.md")], ["A.md"])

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
        malformed_type = {"nodes": [{"id": "x", "type": [], "x": 0, "y": 0,
                                              "width": 1, "height": 1}], "edges": []}
        self.assertTrue(any("type is unsupported" in item
                            for item in validate_canvas(malformed_type)))

    def test_research_core_publishes_verified_result_as_linked_vault_notes(self):
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.domain import EvidenceRelation

        class Provider:
            def research(self, request):
                return ResearchDraft(
                    title="A tested research result",
                    summary="A result published as native Markdown notes.",
                    sources=(SourceMaterial(
                        "https://example.org/paper", "text/plain",
                        "2026-12-06T00:00:00Z", "The measured value is 23.",
                    ),),
                    claims=(ClaimDraft("The measured value is 23.", (
                        EvidenceDraft(0, EvidenceRelation.SUPPORTS, "paragraph 1",
                                      "The source states the value explicitly."),
                    )),),
                )

        with ContentAddressedArtifactStore(Path(self.temp.name) / "artifacts") as store:
            execution = ResearchIntelligenceCore(
                store, graph_memory=self.memory, obsidian_vault=self.vault
            ).run(
                ResearchRequest("What value was measured?", "Single source", "test",
                                "2026-12-06T00:00:00Z"),
                Provider(),
            )
        result_path = "research/" + execution.bundle.result.result_id[:20] + ".md"
        result_note = self.root / result_path
        self.assertTrue(result_note.is_file())
        result_note_text = result_note.read_text(encoding="utf-8")
        self.assertIn("A result published as native Markdown notes", result_note_text)
        claim_path = "claims/" + execution.bundle.graph.claims[next(iter(
            execution.bundle.graph.claims
        ))].claim_id[:20] + ".md"
        self.assertEqual([path for path, _ in self.vault.backlinks(claim_path)], [result_path])
        source_path = "sources/" + execution.bundle.graph.sources[next(iter(
            execution.bundle.graph.sources
        ))].source_id[:20] + ".md"
        source_note_text = (self.root / source_path).read_text(encoding="utf-8")
        self.assertIn("The measured value is 23.", source_note_text)
        source_backlinks = {path for path, _ in self.vault.backlinks(source_path)}
        self.assertIn(claim_path, source_backlinks)
        self.assertIn(result_path, source_backlinks)
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_hypothesis_research_note_uses_real_markdown_line_breaks(self):
        run_id = "b" * 64
        artifact_id = "a" * 64
        run_node_id = "research-run:" + run_id
        self.memory.append_node(
            run_node_id,
            "hypothesis_research_run",
            {"artifact_id": artifact_id, "status": "completed"},
        )
        execution = {
            "schema": "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1",
            "run_id": run_id,
            "question": "A bounded test of the reasoning provider publisher",
            "scope": "Markdown rendering contract",
            "hypotheses": [],
            "observations": [],
            "assessments": [],
            "critiques": [],
            "iteration_count": 1,
            "termination_reason": "completed",
            "evidence_level": "computational",
            "empirical_validation": "not_performed",
            "limitations": ["Synthetic regression fixture only."],
            "provider_metadata": {"provider": "test-provider"},
        }
        path = self.vault.publish_hypothesis_research_execution(
            execution, artifact_id,
        )
        note = (self.root / path).read_text(encoding="utf-8")
        self.assertIn("## Reasoning provider provenance\n\n", note)
        self.assertNotIn(r"## Reasoning provider provenance\\n\\n", note)
        self.assertIn('{"provider":"test-provider"}', note)
        self.assertIn("Provider assessments are recorded interpretations", note)
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_research_core_pbe_is_persisted_and_linked_to_research(self):
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.core import ResearchIntelligenceCore
        from engine.pbe import Example, SynthesisConfig

        related_id = "a" * 64
        self.memory.append_node(related_id, "research_result", {"title": "Existing research"})
        research_note = "research/" + related_id[:20] + ".md"
        self.vault._write_note(
            research_note,
            '---\ntitle: "Existing research"\n---\nA prior research result.\n',
        )
        self.vault.sync()

        training = (
            Example({"x": 1}, 2),
            Example({"x": 2}, 4),
            Example({"x": 3}, 6),
        )
        validation = (Example({"x": 7}, 14),)
        with ContentAddressedArtifactStore(Path(self.temp.name) / "pbe-artifacts") as store:
            core = ResearchIntelligenceCore(
                store, graph_memory=self.memory, obsidian_vault=self.vault
            )
            execution = core.synthesize_program(
                "double numeric input", training, validation,
                SynthesisConfig(max_cost=3),
                related_research_result_id=related_id,
            )
            artifact = store.get("pbe.synthesis", execution.artifact_id)

        self.assertTrue(execution.result.verified, execution.result.reason)
        self.assertTrue(artifact["verified"])
        self.assertEqual(artifact["validation"], [{"input": {"x": 7}, "output": 14}])
        synthesis_node = self.memory.get_node(execution.graph_node_id)
        self.assertTrue(synthesis_node.content["verified"])
        self.assertTrue(any(
            edge.relation == "SYNTHESIZES_FOR"
            for edge in self.memory.neighbors(execution.graph_node_id)
        ))
        self.assertTrue((self.root / execution.published_note_path).is_file())
        self.assertEqual(
            [path for path, _ in self.vault.backlinks(research_note)],
            [execution.published_note_path],
        )

    def test_pbe_research_cli_runs_real_job_and_persists_outputs(self):
        import contextlib
        import io
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.pbe_research_cli import main

        spec = {
            "schema": "FRONTIER-PBE-SPEC-1",
            "name": "double x",
            "training": [
                {"input": {"x": 1}, "output": 2},
                {"input": {"x": 2}, "output": 4},
                {"input": {"x": 3}, "output": 6},
            ],
            "validation": [{"input": {"x": 7}, "output": 14}],
            "config": {"max_cost": 3},
        }
        spec_path = Path(self.temp.name) / "pbe-job.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        store_path = Path(self.temp.name) / "pbe-cli-store"
        graph_path = Path(self.temp.name) / "pbe-cli-graph.sqlite3"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main([
                str(spec_path), "--store", str(store_path),
                "--graph-db", str(graph_path), "--vault", str(self.root),
            ])
        self.assertEqual(code, 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result["verified"])
        self.assertEqual(result["validation_examples"], 1)
        self.assertTrue((self.root / result["published_note_path"]).is_file())
        with ContentAddressedArtifactStore(store_path) as store:
            artifact = store.get("pbe.synthesis", result["artifact_id"])
        self.assertTrue(artifact["verified"])

    def test_formal_proof_note_distinguishes_theorem_scope_from_empirical_truth(self):
        execution = {
            "schema": "FORESELL-PBE-FORMAL-PROOF-EXECUTION-1",
            "name": "doubling identity",
            "artifact_id": "d" * 64,
            "program": {"op": "add", "args": [{"op": "field", "value": ["x"]},
                                               {"op": "field", "value": ["x"]}]},
            "specification": {"op": "mul", "args": [{"op": "const", "value": 2},
                                                     {"op": "field", "value": ["x"]}]},
            "program_expression": "add(x, x)",
            "specification_expression": "mul(2, x)",
            "related_synthesis_artifact_id": None,
            "proved": True,
            "status": "proved",
            "backend": "lean4_mathlib",
            "source_digest": "e" * 64,
            "verification_scope": "Lean kernel proof of polynomial equivalence over Q.",
            "proof": {
                "version": "Lean (version 4.15.0)",
                "diagnostic": "Build succeeded.",
                "execution_receipt": {
                    "receipt_sha256": "a" * 64,
                    "kernel_enforced_sandbox": False,
                },
            },
        }
        path = self.vault.publish_formal_proof_execution(execution)
        note = (self.root / path).read_text(encoding="utf-8")
        self.assertEqual(path, "proofs/" + "d" * 20 + ".md")
        self.assertIn("Formal status:** PROVED", note)
        self.assertIn("What was proved", note)
        self.assertIn("Candidate program: add(x, x)", note)
        self.assertIn("Reference specification: mul(2, x)", note)
        self.assertIn("What this does not prove", note)
        self.assertIn("does not establish that the specification correctly models", note)
        self.assertIn("Lean (version 4.15.0)", note)
        self.assertIn("Execution receipt SHA-256: " + "a" * 64, note)
        self.assertIn("Kernel-enforced sandbox: False", note)
        self.assertEqual(self.vault.backlinks(path), ())
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_formal_proof_note_never_labels_unavailable_backend_as_a_false_theorem(self):
        execution = {
            "schema": "FORESELL-PBE-FORMAL-PROOF-EXECUTION-1",
            "name": "unavailable backend example",
            "artifact_id": "f" * 64,
            "program": {"op": "const", "value": 2},
            "specification": {"op": "const", "value": 3},
            "program_expression": "2",
            "specification_expression": "3",
            "related_synthesis_artifact_id": None,
            "proved": False,
            "status": "backend_unavailable",
            "backend": "lean4_mathlib",
            "source_digest": "a" * 64,
            "verification_scope": "Lean proof was not run.",
            "proof": {"reason": "Lean executable missing"},
        }
        path = self.vault.publish_formal_proof_execution(execution)
        note = (self.root / path).read_text(encoding="utf-8")
        self.assertIn("NOT PROVED", note)
        self.assertIn("not evidence that the statement is false", note)
        self.assertIn("backend_unavailable", note)
        execution["proved"] = True
        with self.assertRaisesRegex(VaultError, "boolean and backend status disagree"):
            self.vault.publish_formal_proof_execution(execution)

    def test_research_core_formal_proof_is_published_to_obsidian(self):
        from unittest.mock import patch
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.core import ResearchIntelligenceCore
        from engine.pbe import Expr

        proof = {
            "schema": "FORESELL-PBE-FORMAL-EQUIVALENCE-1",
            "backend": "lean4_mathlib",
            "status": "proved",
            "proved": True,
            "source_digest": "b" * 64,
            "field_bindings": {"x": "forsell_v0"},
            "proof": {"version": "Lean (version 4.15.0)", "diagnostic": "Build succeeded."},
            "verification_scope": "Lean kernel proof of polynomial equivalence over Q.",
        }
        program = Expr("add", (Expr("field", value=("x",)), Expr("field", value=("x",))))
        specification = Expr("mul", (Expr("const", value=2), Expr("field", value=("x",))))
        with ContentAddressedArtifactStore(Path(self.temp.name) / "formal-proof-store") as store:
            core = ResearchIntelligenceCore(
                store, graph_memory=self.memory, obsidian_vault=self.vault,
            )
            with patch("engine.pbe_formal.prove_pbe_equivalence", return_value=proof):
                execution = core.prove_program_equivalence(
                    "doubling identity", program, specification,
                )
            artifact = store.get("pbe.formal_proof", execution["artifact_id"])
        self.assertTrue(execution["proved"])
        self.assertEqual(execution["published_note_path"],
                         "proofs/" + execution["artifact_id"][:20] + ".md")
        self.assertTrue((self.root / execution["published_note_path"]).is_file())
        self.assertTrue(artifact["proved"])
        self.assertEqual(
            self.memory.get_node(execution["graph_node_id"]).node_type,
            "formal_program_proof",
        )

    def test_obsidian_cli_sync_and_export_are_executable(self):
        import contextlib
        import io
        from engine.obsidian_cli import main

        graph_db = Path(self.temp.name) / "cli-graph.sqlite3"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([
                "--vault", str(self.root), "--graph-db", str(graph_db), "sync"
            ]), 0)
        sync_report = json.loads(output.getvalue())
        self.assertEqual(sync_report["scanned"], 3)
        self.assertEqual(sync_report["event_chain_errors"], [])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([
                "--vault", str(self.root), "--graph-db", str(graph_db),
                "backlinks", "B.md",
            ]), 0)
        self.assertEqual(json.loads(output.getvalue())[0]["source_path"], "A.md")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([
                "--vault", str(self.root), "--graph-db", str(graph_db),
                "search", "destination note", "--limit", "5", "--depth", "1",
            ]), 0)
        search_result = json.loads(output.getvalue())
        self.assertTrue(any(
            item["node_type"] == "obsidian_note_version" and
            item["content"].get("path") == "B.md"
            for item in search_result["results"]
        ))

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([
                "--vault", str(self.root), "--graph-db", str(graph_db),
                "export-canvas", "exports/cli.canvas",
            ]), 0)
        self.assertTrue((self.root / "exports" / "cli.canvas").is_file())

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


    def test_polynomial_research_note_explains_theorem_and_counterexample_trace(self):
        execution = {
            "schema": "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1",
            "name": "sparse square conjecture",
            "status": "THEOREM_PROVED",
            "proof_method": "lean4_mathlib_kernel",
            "theorem_statement": "forall x : Q, x * x = x^2",
            "conjecture_statement": "forall x : Q, x * x = x^2",
            "candidate_expression": "mul(x, x)",
            "specification_expression": "mul(x, x)",
            "what_was_proved": "Polynomial identity over Q.",
            "what_was_not_proved": "No empirical claim was established.",
            "termination_reason": "Lean kernel accepted the generated polynomial identity",
            "iterations": [{
                "iteration": 1,
                "synthesis_artifact_id": "a" * 64,
                "candidate_verified_on_finite_examples": True,
                "formal_proof_status": "rejected",
                "counterexample": {
                    "input": {"x": -2},
                    "expected": 4,
                    "actual": -2,
                    "verification": "exact_rational_evaluation",
                },
            }],
            "counterexamples_added": 1,
            "formal_proof_artifact_id": "c" * 64,
            "related_hypothesis_run_node_id": "research-run:" + "e" * 64,
            "related_hypothesis_artifact_id": "e" * 64,
            "research_delta": {
                "NEW": [
                    {
                        "kind": "exact_counterexample",
                        "counterexample_id": "f" * 64,
                        "iteration": 1,
                        "input": {"x": -2},
                        "expected": 4,
                        "actual": -2,
                    },
                    {
                        "kind": "formal_theorem",
                        "statement": "forall x : Q, x * x = x^2",
                        "proof_method": "lean4_mathlib_kernel",
                        "formal_proof_artifact_id": "c" * 64,
                    },
                ],
                "CHANGED": [{"from": "x", "to": "mul(x, x)", "iteration": 2}],
                "UNCHANGED": [{"item": "symbolic specification", "expression": "mul(x, x)"}],
                "NOT_PROVEN": ["No empirical claim was established."],
                "RETRACTED": [{
                    "iteration": 1,
                    "candidate_expression": "x",
                    "status": "RETRACTED_BY_EXACT_COUNTEREXAMPLE",
                    "counterexample_id": "f" * 64,
                }],
            },
            "artifact_id": "b" * 64,
            "graph_node_id": "polynomial-research:" + "b" * 64,
            "execution_receipt_sha256": "d" * 64,
            "execution_requirement": "host_exact_normalization_allowed",
            "tcb_executions": [],
        }
        path = self.vault.publish_polynomial_research_execution(execution)
        note = (self.root / path).read_text(encoding="utf-8")
        self.assertEqual(path, "mathematics/research_runs/" + "b" * 20 + ".md")
        self.assertIn("Research status:** THEOREM_PROVED", note)
        self.assertIn("forall x : Q, x * x = x^2", note)
        self.assertIn("Exact counterexample input", note)
        self.assertIn('"x": -2', note)
        self.assertIn("Specification value: `4`", note)
        self.assertIn("Candidate value: `-2`", note)
        self.assertIn("Execution receipt SHA-256: " + "d" * 64, note)
        self.assertIn("## Mathematical execution boundary", note)
        self.assertIn("host_exact_normalization_allowed", note)
        self.assertIn("## Research delta", note)
        self.assertIn("### NEW", note)
        self.assertIn("### CHANGED", note)
        self.assertIn("### UNCHANGED", note)
        self.assertIn("### NOT_PROVEN", note)
        self.assertIn("### RETRACTED", note)
        self.assertIn("Candidate retracted: x", note)
        self.assertIn("Candidate changed: x → mul(x, x)", note)
        self.assertIn("Preceding hypothesis run: research-run:" + "e" * 64, note)
        self.assertIn("No empirical claim was established.", note)
        self.assertEqual(self.memory.verify_event_chain(), ())


if __name__ == "__main__":
    unittest.main()
