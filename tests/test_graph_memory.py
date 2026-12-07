from __future__ import annotations

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path

from engine.graph_memory import GraphMemory


class GraphMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "memory.sqlite3"
        self.memory = GraphMemory(self.path)

    def tearDown(self):
        self.memory.close()
        self.temp.cleanup()

    def test_nodes_edges_search_and_reopen_are_persistent(self):
        self.memory.append_node("s1", "source", {"title": "Primary paper"})
        self.memory.append_node("c1", "claim", {"statement": "A measured effect exists"})
        self.memory.append_edge("e1", "c1", "s1", "SUPPORTED_BY", {"locator": "p. 4"})
        self.assertEqual(len(self.memory.neighbors("s1")), 1)
        self.assertEqual(self.memory.search_nodes("measured")[0].node_id, "c1")
        self.memory.close()
        with GraphMemory(self.path) as reopened:
            self.assertEqual(reopened.get_node("c1").content["statement"],
                             "A measured effect exists")
            self.assertEqual(reopened.verify_event_chain(), ())

    def test_projection_audit_detects_tampering_while_event_chain_remains_valid(self):
        self.memory.append_node("projection-node", "claim", {"statement": "original"})
        self.memory._db.execute("DROP TRIGGER graph_nodes_no_update")
        self.memory._db.execute(
            "UPDATE graph_node_versions SET content_json=? WHERE node_id=? AND version=1",
            (b'{"statement":"tampered"}', "projection-node"),
        )
        self.assertEqual(self.memory.verify_event_chain(), ())
        errors = self.memory.verify_projection()
        self.assertTrue(any("node projection mismatch projection-node" in item for item in errors))
        report = self.memory.validate_knowledge(persist=False)
        self.assertGreater(report["summary"]["projection_error_count"], 0)

    def test_projection_audit_accepts_consistent_node_and_edge_events(self):
        self.memory.append_node("projection-source", "source", {"title": "source"})
        self.memory.append_node("projection-claim", "claim", {"statement": "claim"})
        self.memory.append_edge(
            "projection-edge", "projection-claim", "projection-source", "SUPPORTS",
            {"locator": "p. 1"},
        )
        self.assertEqual(self.memory.verify_projection(), ())

    def test_concurrent_writers_use_serializable_event_chain(self):
        second = GraphMemory(self.path)
        errors = []

        def write_batch(memory, prefix):
            try:
                for index in range(20):
                    memory.append_node(
                        f"{prefix}-{index}", "note", {"writer": prefix, "index": index}
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=write_batch, args=(self.memory, "left")),
            threading.Thread(target=write_batch, args=(second, "right")),
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertEqual(len(self.memory.search_nodes('"writer"')), 40)
            self.assertEqual(self.memory.verify_event_chain(), ())
        finally:
            second.close()

    def test_node_correction_appends_version_and_preserves_history(self):
        self.memory.append_node("claim-1", "claim", {"statement": "old"})
        self.memory.append_node("claim-1", "claim", {"statement": "corrected"})
        self.assertEqual([n.version for n in self.memory.history("claim-1")], [1, 2])
        self.assertEqual(self.memory.get_node("claim-1", 1).content["statement"], "old")
        self.assertEqual(self.memory.get_node("claim-1").content["statement"], "corrected")

    def test_identical_node_and_edge_writes_are_idempotent(self):
        first = self.memory.append_node("s", "source", {"uri": "urn:s"})
        again = self.memory.append_node("s", "source", {"uri": "urn:s"})
        self.assertEqual(first.version, again.version)
        self.memory.append_node("c", "claim", {"statement": "x"})
        edge = self.memory.append_edge("e", "c", "s", "SUPPORTS")
        self.assertEqual(edge, self.memory.append_edge("e", "c", "s", "SUPPORTS"))
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_missing_edge_endpoint_is_rejected_atomically(self):
        self.memory.append_node("source", "source", {})
        with self.assertRaises(KeyError):
            self.memory.append_edge("e", "source", "missing", "SUPPORTS")
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_research_bundle_projection_persists_result_and_provenance(self):
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.domain import EvidenceRelation

        class Provider:
            def research(self, request):
                return ResearchDraft(
                    title="Measured outcome", summary="Bounded source-backed result",
                    sources=(SourceMaterial("urn:paper:1", "text/plain",
                        "2026-12-06T00:00:00Z", "The observed result is 17."),),
                    claims=(ClaimDraft("The source reports 17.", (EvidenceDraft(
                        0, EvidenceRelation.SUPPORTS, "line 1", "Explicit source text."
                    ),)),),
                )

        artifact_path = Path(self.temp.name) / "artifacts"
        with ContentAddressedArtifactStore(artifact_path) as store:
            execution = ResearchIntelligenceCore(store, self.memory).run(
                ResearchRequest("What result?", "One source", "test", "2026-12-06T00:00:00Z"),
                Provider(),
            )
        result = self.memory.get_node(execution.bundle.result.result_id)
        self.assertEqual(result.node_type, "research_result")
        self.assertEqual(result.content["verification_scope"],
                         "structural_and_artifact_integrity_only")
        self.assertEqual(len(self.memory.search_nodes("reports 17", node_type="claim")), 1)
        self.assertTrue(self.memory.neighbors(result.node_id))
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_research_core_automatically_uses_and_records_prior_graph_knowledge(self):
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.domain import EvidenceRelation
        from engine.obsidian_vault import ObsidianVault

        prior = self.memory.append_node("prior-note-version", "obsidian_note_version", {
            "path": "literature/prior.md",
            "title": "Graph Memory prior note",
            "body": "Graph memory stores prior knowledge for research retrieval.",
        })
        vault_root = Path(self.temp.name) / "knowledge-vault"
        (vault_root / "literature").mkdir(parents=True)
        (vault_root / "literature" / "prior.md").write_text(
            "# Graph Memory prior note\n\n"
            "Graph memory stores prior knowledge for research retrieval.\n",
            encoding="utf-8",
        )
        vault = ObsidianVault(vault_root, self.memory)
        captured = {}

        class Provider:
            def research(self, request):
                captured["context"] = request.knowledge_context
                return ResearchDraft(
                    title="Research with recalled context",
                    summary="The provider received version-pinned prior knowledge.",
                    sources=(SourceMaterial(
                        "urn:prior-context:test", "text/plain",
                        "2026-12-06T00:00:00Z", "A fresh independent source.",
                    ),),
                    claims=(ClaimDraft("The fresh source reports a result.", (
                        EvidenceDraft(0, EvidenceRelation.SUPPORTS, "line 1",
                                      "The new source explicitly supports the claim."),
                    )),),
                )

        with ContentAddressedArtifactStore(Path(self.temp.name) / "context-artifacts") as store:
            execution = ResearchIntelligenceCore(store, self.memory, vault).run(
                ResearchRequest(
                    "How does graph memory retrieve prior knowledge?",
                    "Prior knowledge retrieval", "test", "2026-12-06T00:00:00Z",
                ),
                Provider(),
            )

        self.assertEqual(len(captured["context"]), 1)
        context = captured["context"][0]
        self.assertEqual(context["node_id"], prior.node_id)
        self.assertEqual(context["version"], prior.version)
        self.assertIn("prior knowledge", context["content"]["body"])
        result_node = self.memory.get_node(execution.bundle.result.result_id)
        self.assertEqual(result_node.content["prior_knowledge_refs"], [{
            "node_id": prior.node_id,
            "version": prior.version,
            "node_type": "obsidian_note_version",
        }])
        prior_edges = [
            edge for edge in self.memory.neighbors(result_node.node_id)
            if edge.relation == "USES_PRIOR_KNOWLEDGE"
        ]
        self.assertEqual(len(prior_edges), 1)
        self.assertEqual(prior_edges[0].target_id, prior.node_id)
        self.assertEqual(prior_edges[0].properties["context_version"], prior.version)
        result_note = vault_root / "research" / (execution.bundle.result.result_id[:20] + ".md")
        self.assertIn("[[literature/prior]]", result_note.read_text(encoding="utf-8"))
        self.assertEqual(
            [path for path, _ in vault.backlinks("literature/prior.md")],
            ["research/" + execution.bundle.result.result_id[:20] + ".md"],
        )
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_backlinks_and_directional_breadth_first_traversal(self):
        self.memory.append_node("note-a", "note", {"title": "A"})
        self.memory.append_node("note-b", "note", {"title": "B"})
        self.memory.append_node("note-c", "note", {"title": "C"})
        self.memory.append_edge("edge-ab", "note-a", "note-b", "LINKS_TO")
        self.memory.append_edge("edge-bc", "note-b", "note-c", "DERIVED_FROM")

        self.assertEqual(
            [(edge.source_id, edge.target_id) for edge in self.memory.backlinks("note-c")],
            [("note-b", "note-c")],
        )
        self.assertEqual(
            [edge.edge_id for edge in self.memory.neighbors("note-b", relation="LINKS_TO")],
            ["edge-ab"],
        )
        self.assertEqual(
            [node.node_id for node in self.memory.traverse(
                "note-a", max_depth=2, direction="outgoing"
            )],
            ["note-a", "note-b", "note-c"],
        )
        self.assertEqual(
            [node.node_id for node in self.memory.traverse(
                "note-c", max_depth=2, direction="incoming"
            )],
            ["note-c", "note-b", "note-a"],
        )

    def test_ranked_full_text_search_requires_all_terms_and_filters_type(self):
        self.memory.append_node(
            "claim-alpha", "claim",
            {"statement": "Neural retrieval improves scientific knowledge discovery"},
        )
        self.memory.append_node(
            "claim-beta", "claim",
            {"statement": "Neural retrieval for image compression"},
        )
        self.memory.append_node(
            "source-alpha", "source",
            {"title": "Scientific knowledge discovery survey"},
        )
        matches = self.memory.search_nodes("scientific knowledge", limit=10)
        self.assertEqual({node.node_id for node in matches}, {"claim-alpha", "source-alpha"})
        self.assertEqual(
            {node.node_id for node in self.memory.search_nodes(
                "neural retrieval", node_type="claim"
            )},
            {"claim-alpha", "claim-beta"},
        )

    def test_search_projection_tracks_latest_version_without_erasing_history(self):
        self.memory.append_node("versioned-note", "note", {"body": "obsolete catalyst hypothesis"})
        self.memory.append_node("versioned-note", "note", {"body": "corrected enzyme hypothesis"})
        self.assertEqual(self.memory.search_nodes("obsolete catalyst"), ())
        latest = self.memory.search_nodes("corrected enzyme")
        self.assertEqual([(node.node_id, node.version) for node in latest], [("versioned-note", 2)])
        self.assertEqual(len(self.memory.history("versioned-note")), 2)

    def test_retrieval_expands_search_hits_to_persisted_provenance_context_after_restart(self):
        database = Path(self.temp.name) / "knowledge-reopen.sqlite3"
        with GraphMemory(database) as memory:
            memory.append_node("paper-1", "source", {
                "title": "Graph retrieval in scientific memory",
                "uri": "https://example.org/paper",
            })
            memory.append_node("claim-1", "claim", {
                "statement": "Graph retrieval improves scientific memory navigation",
            })
            memory.append_node("result-1", "research_result", {
                "summary": "A bounded result about graph retrieval",
            })
            memory.append_edge("claim-paper", "claim-1", "paper-1", "SUPPORTED_BY")
            memory.append_edge("result-claim", "result-1", "claim-1", "CONTAINS_CLAIM")
        with GraphMemory(database) as reopened:
            context = reopened.retrieve_context("scientific memory", limit=5, max_depth=2)
            ids = {node.node_id for node in context}
            self.assertTrue({"paper-1", "claim-1"}.issubset(ids))
            self.assertEqual(reopened.verify_event_chain(), ())

    def test_search_falls_back_when_fts5_is_unavailable(self):
        self.memory.append_node("fallback-node", "note", {"body": "portable search fallback"})
        self.memory._fts_available = False
        self.assertEqual(
            [node.node_id for node in self.memory.search_nodes("portable search")],
            ["fallback-node"],
        )


    @unittest.skipUnless(__import__("os").name == "posix", "POSIX permission contract")
    def test_database_and_wal_sidecars_are_private(self):
        import os
        self.memory.append_node("private-node", "note", {"body": "private research data"})
        for candidate in (
            self.path,
            Path(str(self.path) + "-wal"),
            Path(str(self.path) + "-shm"),
        ):
            if candidate.exists():
                self.assertEqual(os.stat(candidate, follow_symlinks=False).st_mode & 0o777, 0o600)

    @unittest.skipUnless(__import__("os").name == "posix", "POSIX symlink contract")
    def test_database_symlink_is_rejected(self):
        target = Path(self.temp.name) / "external.sqlite3"
        target.write_bytes(b"not a GraphMemory database")
        link = Path(self.temp.name) / "linked.sqlite3"
        link.symlink_to(target)
        with self.assertRaisesRegex(PermissionError, "owned regular file"):
            GraphMemory(link)
        self.assertEqual(target.read_bytes(), b"not a GraphMemory database")

    def test_knowledge_audit_fails_closed_on_corrupt_projection_json(self):
        self.memory.append_node("audit-source", "literature_source", {
            "title": "Source", "uri": "https://example.org/source",
            "source_artifact_id": "a" * 64,
        })
        self.memory.append_node("audit-claim", "claim", {
            "statement": "A recorded claim.",
        })
        self.memory.append_edge(
            "audit-edge", "audit-claim", "audit-source", "SUPPORTS",
            {"locator": "abstract", "rationale": "Recorded annotation."},
        )
        self.memory._db.execute("DROP TRIGGER graph_edges_no_update")
        self.memory._db.execute(
            "UPDATE graph_edges SET properties_json=? WHERE edge_id=?",
            (b"not-json", "audit-edge"),
        )
        report = self.memory.validate_knowledge(persist=False)
        self.assertFalse(report["healthy"])
        self.assertFalse(report["audit_persisted"])
        self.assertGreater(report["summary"]["projection_error_count"], 0)
        self.assertEqual(report["claims"], [])
        self.assertIn("GRAPH_STORAGE_INTEGRITY_FAILURE", [
            item["code"] for item in report["integrity_issues"]
        ])

    def test_event_chain_detects_payload_tampering_after_trigger_bypass(self):
        self.memory.append_node("tamper-node", "claim", {"statement": "original"})
        self.memory._db.execute("DROP TRIGGER graph_events_no_update")
        self.memory._db.execute(
            "UPDATE graph_events SET payload=? WHERE sequence=1",
            (b'{"node_id":"tampered"}',),
        )
        errors = self.memory.verify_event_chain()
        self.assertTrue(any("hash mismatch" in error for error in errors))


    def test_event_chain_reports_unparseable_payload_instead_of_raising(self):
        self.memory.append_node("invalid-json-node", "claim", {"statement": "original"})
        self.memory._db.execute("DROP TRIGGER graph_events_no_update")
        self.memory._db.execute(
            "UPDATE graph_events SET payload=? WHERE sequence=1",
            (b"\\xffnot-json",),
        )
        errors = self.memory.verify_event_chain()
        self.assertTrue(any("payload invalid" in item for item in errors))
        integrity = self.memory.integrity_check()
        self.assertFalse(integrity["healthy"])
        self.assertTrue(any("payload invalid" in item for item in integrity["event_chain_errors"]))

    def test_persist_evidence_graph_rolls_back_all_nodes_and_edges_on_failure(self):
        from types import SimpleNamespace
        from engine.domain import Claim, EvidenceLink, EvidenceRelation, SourceSnapshot

        source = SourceSnapshot.create(
            uri="https://example.org/source",
            captured_at="2026-12-07T00:00:00Z",
            media_type="text/plain",
            content_digest="a" * 64,
            content_artifact_id="b" * 64,
        )
        claim = Claim.create(
            statement="The source supports a bounded claim.",
            created_at="2026-12-07T00:00:00Z",
            author="test",
            scope="atomic graph projection",
        )
        link = EvidenceLink.create(
            claim_id=claim.claim_id,
            source_id=source.source_id,
            relation=EvidenceRelation.SUPPORTS,
            locator="line 1",
            rationale="Injected failure validates atomicity.",
        )
        graph = SimpleNamespace(
            sources={source.source_id: source},
            claims={claim.claim_id: claim},
            links={link.link_id: link},
        )
        original_append_edge = self.memory.append_edge

        def fail_edge(*args, **kwargs):
            raise RuntimeError("injected evidence-edge failure")

        self.memory.append_edge = fail_edge
        try:
            with self.assertRaisesRegex(RuntimeError, "injected evidence-edge failure"):
                self.memory.persist_evidence_graph(graph)
        finally:
            self.memory.append_edge = original_append_edge

        with self.assertRaises(KeyError):
            self.memory.get_node(source.source_id)
        with self.assertRaises(KeyError):
            self.memory.get_node(claim.claim_id)
        self.assertEqual(self.memory.verify_event_chain(), ())
        self.assertEqual(self.memory.verify_projection(), ())

    def test_event_log_cannot_be_updated_or_deleted(self):
        self.memory.append_node("n", "claim", {"statement": "immutable event"})
        with self.assertRaises(Exception):
            self.memory._db.execute("DELETE FROM graph_events")
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_research_bundle_projection_rolls_back_as_one_unit(self):
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.domain import EvidenceRelation

        class Provider:
            def research(self, request):
                return ResearchDraft(
                    title="Atomic result", summary="Must not partially persist",
                    sources=(SourceMaterial("urn:atomic:1", "text/plain",
                        "2026-12-06T00:00:00Z", "Atomic source content."),),
                    claims=(ClaimDraft("Atomic claim.", (EvidenceDraft(
                        0, EvidenceRelation.SUPPORTS, "line 1", "Source supports claim."
                    ),)),),
                )

        artifact_path = Path(self.temp.name) / "atomic-artifacts"
        with ContentAddressedArtifactStore(artifact_path) as store:
            execution = ResearchIntelligenceCore(store).run(
                ResearchRequest("Atomicity?", "Failure injection", "test",
                                "2026-12-06T00:00:00Z"),
                Provider(),
            )

        original_append_edge = self.memory.append_edge
        calls = 0

        def fail_on_second_edge(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("injected edge-write failure")
            return original_append_edge(*args, **kwargs)

        self.memory.append_edge = fail_on_second_edge
        try:
            with self.assertRaisesRegex(RuntimeError, "injected edge-write failure"):
                self.memory.persist_research_bundle(
                    execution.bundle.graph, execution.bundle.result,
                    execution.bundle.experiments, execution.verification.to_dict(),
                )
        finally:
            self.memory.append_edge = original_append_edge

        self.assertEqual(self.memory.search_nodes("Atomic source content"), ())
        self.assertEqual(self.memory.search_nodes("Atomic claim"), ())
        self.assertEqual(self.memory.verify_event_chain(), ())


    def test_literature_source_records_are_audited_and_date_only_publication_is_valid(self):
        self.memory.append_node("literature-source-audit", "literature_source", {
            "schema": "FORESELL-LITERATURE-RECORD-1",
            "provider": "Europe PMC",
            "record_id": "MED:98765",
            "title": "A source with date-only metadata",
            "uri": "https://example.org/record/98765",
            "source_type": "journal_article",
            "publisher": "Example Publisher",
            "published_at": "2026-12-05",
            "peer_reviewed": False,
            "source_artifact_id": "a" * 64,
        })
        self.memory.append_node("literature-linked-claim", "claim", {
            "statement": "A claim linked to a literature source record.",
        })
        self.memory.append_edge(
            "literature-source-evidence", "literature-linked-claim",
            "literature-source-audit", "SUPPORTS",
            {"locator": "abstract", "rationale": "Source record is explicitly linked."},
        )
        report = self.memory.validate_knowledge(
            persist=False, max_source_age_days=5, as_of="2026-12-07T00:00:00Z",
        )
        source = next(
            item for item in report["sources"]
            if item["source_id"] == "literature-source-audit"
        )
        claim = next(
            item for item in report["claims"]
            if item["claim_id"] == "literature-linked-claim"
        )
        self.assertEqual(source["node_type"], "literature_source")
        self.assertEqual(source["artifact_id"], "a" * 64)
        self.assertEqual(source["status"], "metadata_well_formed")
        self.assertEqual(source["recency_status"], "within_window")
        self.assertEqual(claim["status"], "supported_by_recorded_evidence")
        self.assertEqual(claim["truth_assessment"], "not_determined")

    def test_knowledge_validation_distinguishes_recorded_support_from_truth(self):
        self.memory.append_node("source-valid", "source", {
            "uri": "https://example.org/paper",
            "captured_at": "2026-12-06T00:00:00Z",
            "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64,
        })
        self.memory.append_node("claim-valid", "claim", {
            "statement": "The measured effect is positive."
        })
        self.memory.append_edge("evidence-valid", "claim-valid", "source-valid",
                                "SUPPORTS", {
                                    "locator": "p. 2",
                                    "rationale": "Explicitly annotated evidence.",
                                })
        report = self.memory.validate_knowledge(persist=False)
        claim = next(item for item in report["claims"] if item["claim_id"] == "claim-valid")
        self.assertEqual(claim["status"], "supported_by_recorded_evidence")
        self.assertEqual(claim["truth_assessment"], "not_determined")

    def test_knowledge_validation_detects_conflict_and_insufficient_evidence(self):
        for source_id in ("source-a", "source-b"):
            self.memory.append_node(source_id, "source", {
                "uri": "https://example.org/" + source_id,
                "content_digest": "a" * 64,
                "content_artifact_id": "b" * 64,
            })
        self.memory.append_node("claim-conflict", "claim", {"statement": "Claim A"})
        self.memory.append_edge("edge-support", "claim-conflict", "source-a",
                                "SUPPORTS", {"locator": "p. 1", "rationale": "Supports."})
        self.memory.append_edge("edge-contradict", "claim-conflict", "source-b",
                                "CONTRADICTS", {"locator": "p. 3", "rationale": "Contradicts."})
        self.memory.append_node("claim-empty", "claim", {"statement": "Claim B"})
        report = self.memory.validate_knowledge(persist=False)
        statuses = {item["claim_id"]: item["status"] for item in report["claims"]}
        self.assertEqual(statuses["claim-conflict"], "conflicted")
        self.assertEqual(statuses["claim-empty"], "insufficient_evidence")

    def test_knowledge_validation_flags_incomplete_provenance_and_persists_audit(self):
        self.memory.append_node("source-incomplete", "source", {
            "uri": "https://example.org/paper",
            "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64,
        })
        self.memory.append_node("claim-incomplete", "claim", {"statement": "Claim"})
        self.memory.append_edge("edge-incomplete", "claim-incomplete", "source-incomplete",
                                "SUPPORTS", {"locator": "", "rationale": ""})
        report = self.memory.validate_knowledge(persist=True)
        claim = next(item for item in report["claims"]
                     if item["claim_id"] == "claim-incomplete")
        self.assertEqual(claim["status"], "invalid_provenance")
        self.assertTrue(report["audit_node_id"].startswith("knowledge-validation:"))
        second = self.memory.validate_knowledge(persist=True)
        self.assertEqual(report["audit_node_id"], second["audit_node_id"])
        self.assertEqual(self.memory.get_node(report["audit_node_id"]).node_type,
                         "knowledge_validation")


    def test_research_core_marks_recalled_claims_with_validation_state(self):
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.domain import EvidenceRelation

        self.memory.append_node("validation-source", "source", {
            "uri": "https://example.org/validation",
            "captured_at": "2026-12-06T00:00:00Z",
            "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64,
        })
        self.memory.append_node("validation-claim", "claim", {
            "statement": "Graph Memory evidence validation separates recorded support from truth."
        })
        self.memory.append_edge(
            "validation-evidence", "validation-claim", "validation-source",
            "SUPPORTS", {"locator": "p. 5", "rationale": "The source explicitly describes this distinction."},
        )
        captured = {}

        class Provider:
            def research(self, request):
                captured["context"] = request.knowledge_context
                return ResearchDraft(
                    title="Validation context check",
                    summary="Provider received audited claim metadata.",
                    sources=(SourceMaterial(
                        "urn:validation:fresh", "text/plain",
                        "2026-12-06T00:00:00Z", "Fresh independent source.",
                    ),),
                    claims=(ClaimDraft("A fresh claim.", (
                        EvidenceDraft(0, EvidenceRelation.SUPPORTS, "line 1",
                                      "The source explicitly supports the fresh claim."),
                    )),),
                )

        with ContentAddressedArtifactStore(Path(self.temp.name) / "validation-artifacts") as store:
            ResearchIntelligenceCore(store, self.memory).run(
                ResearchRequest(
                    "How does Graph Memory evidence validation separate recorded support from truth?",
                    "Validation-state retrieval", "test", "2026-12-06T00:00:00Z",
                ),
                Provider(),
            )

        recalled = next(item for item in captured["context"]
                        if item["node_id"] == "validation-claim")
        self.assertEqual(recalled["validation"]["status"], "supported_by_recorded_evidence")
        self.assertEqual(recalled["validation"]["truth_assessment"], "not_determined")
        self.assertIn("not an established fact", recalled["instruction"])


    def test_source_validation_reports_recency_authority_and_duplicate_fingerprints(self):
        for source_id, digest in (("source-one", "a" * 64), ("source-two", "b" * 64)):
            self.memory.append_node(source_id, "source", {
                "uri": "https://publisher.example/" + source_id,
                "content_digest": digest,
                "content_artifact_id": digest,
                "doi": "10.1234/shared-paper",
                "publisher": "Example Academic Press",
                "source_type": "journal_article",
                "peer_reviewed": True,
                "published_at": "2020-01-01T00:00:00Z",
            })
        self.memory.append_node("source-claim", "claim", {
            "statement": "A claim supported by duplicate records."
        })
        for edge_id, source_id in (("evidence-one", "source-one"),
                                    ("evidence-two", "source-two")):
            self.memory.append_edge(edge_id, "source-claim", source_id, "SUPPORTS", {
                "locator": "p. 1", "rationale": "Provider-annotated support.",
            })
        report = self.memory.validate_knowledge(
            persist=False, max_source_age_days=365, as_of="2026-12-06T00:00:00Z"
        )
        claim = next(item for item in report["claims"] if item["claim_id"] == "source-claim")
        self.assertEqual(claim["source_independence_status"], "possible_duplicate_sources_detected")
        self.assertEqual(set(claim["possible_duplicate_source_ids"]), {"source-one", "source-two"})
        self.assertEqual(claim["source_recency"]["stale"], 2)
        source = next(item for item in report["sources"] if item["source_id"] == "source-one")
        self.assertEqual(source["authority_metadata_status"], "provider_asserted_unverified")
        self.assertEqual(source["authority_verification"], "not_independently_verified")

    def test_experiment_validation_checks_replication_record_completeness(self):
        self.memory.append_node("claim-exp", "claim", {"statement": "An experimentally tested claim."})
        self.memory.append_node("experiment-source-original", "source", {
            "uri": "https://example.org/original", "content_digest": "a" * 64,
            "content_artifact_id": "d" * 64, "text_digest": "1" * 64,
        })
        self.memory.append_node("experiment-source-replica", "source", {
            "uri": "https://example.org/replica", "content_digest": "b" * 64,
            "content_artifact_id": "e" * 64, "text_digest": "2" * 64,
        })
        self.memory.append_node("experiment-original", "experiment", {
            "protocol": "fixed protocol v1",
            "protocol_digest": hashlib.sha256(b"fixed protocol v1").hexdigest(),
            "inputs": ["d" * 64],
            "environment": "lab A",
            "started_at": "2026-12-01T00:00:00Z",
            "completed_at": "2026-12-01T01:00:00Z",
            "claim_ids": ["claim-exp"],
            "outcome": {"metric": "yield", "value": "12.5", "unit": "percent"},
            "replication_of": None,
        })
        self.memory.append_node("experiment-replica", "experiment", {
            "protocol": "fixed protocol v1",
            "protocol_digest": hashlib.sha256(b"fixed protocol v1").hexdigest(),
            "inputs": ["e" * 64],
            "environment": "lab B",
            "started_at": "2026-12-02T00:00:00Z",
            "completed_at": "2026-12-02T01:00:00Z",
            "claim_ids": ["claim-exp"],
            "outcome": {"metric": "yield", "value": "12.5", "unit": "percent"},
            "replication_of": "experiment-original",
        })
        self.memory.append_edge("experiment-original-input", "experiment-original",
                                "experiment-source-original", "USES_INPUT")
        self.memory.append_edge("experiment-replica-input", "experiment-replica",
                                "experiment-source-replica", "USES_INPUT")
        report = self.memory.validate_knowledge(persist=False)
        replica = next(item for item in report["experiments"]
                       if item["experiment_id"] == "experiment-replica")
        self.assertEqual(replica["status"], "replication_record_complete")
        self.assertEqual(replica["outcome_comparison"], "exact_numeric_match")
        self.assertEqual(replica["scientific_replication_conclusion"], "not_determined")

    def test_experiment_replication_rejects_shared_inputs_and_protocol_mismatch(self):
        self.memory.append_node("claim-exp", "claim", {"statement": "Test claim."})
        self.memory.append_node("replication-shared-source", "source", {
            "uri": "https://example.org/shared", "content_digest": "a" * 64,
            "content_artifact_id": "d" * 64, "text_digest": "3" * 64,
        })
        self.memory.append_node("experiment-original", "experiment", {
            "protocol_digest": "a" * 64, "inputs": ["d" * 64],
            "environment": "lab A", "completed_at": "2026-12-01T01:00:00Z",
            "claim_ids": ["claim-exp"],
            "outcome": {"metric": "yield", "value": 1, "unit": "unit"},
        })
        self.memory.append_node("experiment-replica", "experiment", {
            "protocol_digest": "b" * 64, "inputs": ["d" * 64],
            "environment": "lab B", "completed_at": "2026-12-02T01:00:00Z",
            "claim_ids": ["claim-exp"],
            "outcome": {"metric": "yield", "value": 1, "unit": "unit"},
            "replication_of": "experiment-original",
        })
        self.memory.append_edge("replication-original-input", "experiment-original",
                                "replication-shared-source", "USES_INPUT")
        self.memory.append_edge("replication-replica-input", "experiment-replica",
                                "replication-shared-source", "USES_INPUT")
        report = self.memory.validate_knowledge(persist=False)
        replica = next(item for item in report["experiments"]
                       if item["experiment_id"] == "experiment-replica")
        self.assertEqual(replica["status"], "incomplete_replication_record")
        self.assertIn("protocol_mismatch", replica["issues"])
        self.assertIn("replica_protocol_digest_invalid", replica["issues"])
        self.assertIn("independent_inputs_not_established", replica["issues"])


    def test_replication_audit_handles_malformed_reference_and_protocol_metadata(self):
        self.memory.append_node("malformed-replication", "experiment", {
            "replication_of": [],
            "protocol": "claimed protocol",
            "protocol_digest": "0" * 64,
            "claim_ids": 7,
            "environment": "lab",
            "completed_at": "2026-12-01T00:00:00Z",
            "outcome": {"metric": "yield", "value": 1, "unit": "unit"},
        })
        report = self.memory.validate_knowledge(persist=False)
        item = next(
            result for result in report["experiments"]
            if result["experiment_id"] == "malformed-replication"
        )
        self.assertEqual(item["status"], "incomplete_replication_record")
        self.assertIn("invalid_original_experiment_reference", item["issues"])

    def test_distinct_dois_and_publishers_are_only_candidate_independence(self):
        for source_id, doi, publisher in (
            ("independent-a", "10.1000/a", "Publisher A"),
            ("independent-b", "10.2000/b", "Publisher B"),
        ):
            self.memory.append_node(source_id, "source", {
                "uri": "https://example.org/" + source_id,
                "content_digest": ("a" if source_id.endswith("a") else "b") * 64,
                "content_artifact_id": ("c" if source_id.endswith("a") else "d") * 64,
                "doi": doi, "publisher": publisher,
            })
        self.memory.append_node("independent-claim", "claim", {"statement": "Test claim"})
        for suffix in ("a", "b"):
            self.memory.append_edge("independent-edge-" + suffix, "independent-claim",
                                    "independent-" + suffix, "SUPPORTS", {
                                        "locator": "p. 1", "rationale": "Recorded evidence.",
                                    })
        report = self.memory.validate_knowledge(persist=False)
        claim = next(item for item in report["claims"]
                     if item["claim_id"] == "independent-claim")
        self.assertEqual(
            claim["source_independence_status"],
            "candidate_independent_sources_not_authenticated",
        )
        self.assertEqual(claim["source_independence_authentication"], "not_performed")

    def test_shared_independence_group_is_not_misclassified_as_duplicate_document(self):
        for source_id, doi, publisher, digest in (
            ("origin-a", "10.1000/origin-a", "Publisher A", "a" * 64),
            ("origin-b", "10.2000/origin-b", "Publisher B", "b" * 64),
        ):
            self.memory.append_node(source_id, "source", {
                "uri": "https://example.org/" + source_id,
                "content_digest": digest,
                "content_artifact_id": digest,
                "doi": doi,
                "publisher": publisher,
                "independence_group": "same-lab-cohort",
            })
        self.memory.append_node("origin-claim", "claim", {"statement": "Origin test claim"})
        for source_id in ("origin-a", "origin-b"):
            self.memory.append_edge(
                "origin-edge-" + source_id, "origin-claim", source_id, "SUPPORTS",
                {"locator": "p. 1", "rationale": "Recorded support."},
            )
        report = self.memory.validate_knowledge(persist=False)
        claim = next(item for item in report["claims"] if item["claim_id"] == "origin-claim")
        self.assertEqual(claim["possible_duplicate_source_ids"], [])
        self.assertEqual(
            set(claim["shared_independence_group_source_ids"]), {"origin-a", "origin-b"}
        )
        self.assertEqual(claim["source_independence_status"], "shared_research_origin_declared")

    def test_source_snapshot_metadata_is_persisted_from_provider(self):
        from engine.core import (
            ClaimDraft, EvidenceDraft, ResearchDraft, ResearchIntelligenceCore,
            ResearchRequest, SourceMaterial,
        )
        from engine.artifact_store import ContentAddressedArtifactStore
        from engine.domain import EvidenceRelation

        class Provider:
            def research(self, request):
                return ResearchDraft(
                    title="Metadata provenance", summary="Capture source metadata.",
                    sources=(SourceMaterial(
                        "https://journal.example/article", "text/html",
                        "2026-12-06T00:00:00Z", "A result.",
                        publisher="Journal Example", authors=("A. Researcher",),
                        published_at="2026-01-01T00:00:00Z",
                        doi="10.1234/example", source_type="journal_article",
                        peer_reviewed=True,
                    ),),
                    claims=(ClaimDraft("The article reports a result.", (
                        EvidenceDraft(0, EvidenceRelation.SUPPORTS, "p. 1",
                                      "The article explicitly reports the result."),
                    )),),
                )

        with ContentAddressedArtifactStore(Path(self.temp.name) / "metadata-artifacts") as store:
            execution = ResearchIntelligenceCore(store, self.memory).run(
                ResearchRequest("What does the article report?", "Metadata test", "test",
                                "2026-12-06T00:00:00Z"),
                Provider(),
            )
        source_node = self.memory.get_node(execution.bundle.graph.sources[next(
            iter(execution.bundle.graph.sources)
        )].source_id)
        self.assertEqual(source_node.content["publisher"], "Journal Example")
        self.assertEqual(source_node.content["doi"], "10.1234/example")
        self.assertEqual(source_node.content["authors"], ["A. Researcher"])


    def test_replication_uses_reported_standard_errors_without_claiming_equivalence(self):
        self.memory.append_node("claim-stat", "claim", {"statement": "Statistical test claim."})
        self.memory.append_node("stat-source-base", "source", {
            "uri": "https://example.org/stat-base", "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64, "text_digest": "4" * 64,
        })
        self.memory.append_node("stat-source-replica", "source", {
            "uri": "https://example.org/stat-replica", "content_digest": "c" * 64,
            "content_artifact_id": "d" * 64, "text_digest": "5" * 64,
        })
        self.memory.append_node("experiment-base-stat", "experiment", {
            "protocol_digest": "f" * 64, "inputs": ["1" * 64],
            "environment": "lab one", "completed_at": "2026-12-01T00:00:00Z",
            "claim_ids": ["claim-stat"],
            "outcome": {
                "metric": "response", "value": "10.0", "unit": "units",
                "standard_error": "0.5", "sample_size": 50,
            },
        })
        self.memory.append_node("experiment-replica-stat", "experiment", {
            "protocol_digest": "f" * 64, "inputs": ["2" * 64],
            "environment": "lab two", "completed_at": "2026-12-02T00:00:00Z",
            "claim_ids": ["claim-stat"],
            "outcome": {
                "metric": "response", "value": "10.2", "unit": "units",
                "standard_error": "0.5", "sample_size": 50,
            },
            "replication_of": "experiment-base-stat",
        })
        self.memory.append_edge("stat-base-input", "experiment-base-stat",
                                "stat-source-base", "USES_INPUT")
        self.memory.append_edge("stat-replica-input", "experiment-replica-stat",
                                "stat-source-replica", "USES_INPUT")
        report = self.memory.validate_knowledge(persist=False)
        replica = next(item for item in report["experiments"]
                       if item["experiment_id"] == "experiment-replica-stat")
        comparison = replica["statistical_comparison"]
        self.assertEqual(comparison["method"], "two-sided_wald_z_approximation")
        self.assertEqual(comparison["status"], "no_detectable_difference_at_alpha_0_05")
        self.assertEqual(replica["scientific_replication_conclusion"], "not_determined")


    def test_contradicting_source_does_not_count_as_independent_corroboration(self):
        self.memory.append_node("support-source", "source", {
            "uri": "https://a.example/paper", "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64, "doi": "10.1000/a", "publisher": "Press A",
        })
        self.memory.append_node("contradict-source", "source", {
            "uri": "https://b.example/paper", "content_digest": "c" * 64,
            "content_artifact_id": "d" * 64, "doi": "10.2000/b", "publisher": "Press B",
        })
        self.memory.append_node("mixed-claim", "claim", {"statement": "A disputed claim"})
        self.memory.append_edge("mixed-support", "mixed-claim", "support-source", "SUPPORTS", {
            "locator": "p. 1", "rationale": "Supports claim.",
        })
        self.memory.append_edge("mixed-contradict", "mixed-claim", "contradict-source",
                                "CONTRADICTS", {
                                    "locator": "p. 4", "rationale": "Contradicts claim.",
                                })
        report = self.memory.validate_knowledge(persist=False)
        claim = next(item for item in report["claims"] if item["claim_id"] == "mixed-claim")
        self.assertEqual(claim["evidence_source_record_count"], 2)
        self.assertEqual(claim["distinct_supporting_source_record_count"], 1)
        self.assertEqual(claim["source_independence_status"], "independence_not_established")


    def test_graph_memory_includes_registry_verifier_result_in_audit(self):
        self.memory.append_node("registry-source", "source", {
            "uri": "https://doi.org/10.1234/example",
            "content_digest": "a" * 64,
            "content_artifact_id": "b" * 64,
            "doi": "10.1234/example",
            "publisher": "Example Press",
        })

        class Verifier:
            def verify(self, source):
                self.assert_source = source["doi"]
                return {"status": "registry_match", "registry": "test-registry"}

        report = self.memory.validate_knowledge(
            persist=False, source_verifier=Verifier()
        )
        source = next(item for item in report["sources"]
                      if item["source_id"] == "registry-source")
        self.assertEqual(source["registry_verification"]["status"], "registry_match")


if __name__ == "__main__":
    unittest.main()
