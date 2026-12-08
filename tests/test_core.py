from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from engine.artifact_store import ContentAddressedArtifactStore
from engine.graph_memory import GraphMemory
from engine.core import (
    ClaimDraft, EvidenceDraft, ResearchDraft, ResearchExecutionError,
    ResearchIntelligenceCore, ResearchRequest, SourceMaterial,
)
from engine.domain import EvidenceRelation


class StaticProvider:
    def __init__(self, draft):
        self.draft = draft
        self.calls = 0

    def research(self, request):
        self.calls += 1
        return self.draft


def sample_draft():
    return ResearchDraft(
        title="Operational evidence review",
        summary="The captured record supports the bounded claim.",
        sources=(SourceMaterial(
            uri="urn:test:source:1", media_type="text/plain",
            captured_at="2026-12-05T00:00:00Z",
            content="Observed value: 42 units.",
        ),),
        claims=(ClaimDraft(
            statement="The captured record reports a value of 42 units.",
            evidence=(EvidenceDraft(
                source_index=0, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="The source explicitly states 42 units.",
            ),),
        ),),
        limitations=("Only one supplied source was assessed.",),
    )


class ResearchCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ContentAddressedArtifactStore(self.temp.name)
        self.core = ResearchIntelligenceCore(self.store)
        self.request = ResearchRequest(
            question="What value does the source report?",
            scope="The supplied source only.", author="test",
            created_at="2026-12-05T00:00:00Z",
        )

    def tearDown(self):
        self.core.close()
        self.store.close()
        self.temp.cleanup()

    def test_obsidian_vault_attaches_to_the_core_owned_graph_memory(self):
        vault_root = Path(self.temp.name) / "research-vault"
        vault_root.mkdir()
        vault = self.core.attach_obsidian_vault(vault_root)

        self.assertIs(vault.memory, self.core.graph_memory)
        self.assertIs(self.core.attach_obsidian_vault(vault_root), vault)
        self.assertEqual(vault.root, vault_root.resolve())

        other_root = Path(self.temp.name) / "other-vault"
        other_root.mkdir()
        with self.assertRaisesRegex(ValueError, "different Obsidian vault"):
            self.core.attach_obsidian_vault(other_root)

    def test_core_rejects_unbounded_pbe_iterables_before_materialization(self):
        from engine.pbe import Example

        consumed = []

        def unbounded():
            index = 0
            while True:
                consumed.append(index)
                yield Example({"x": index}, index)
                index += 1

        with self.assertRaisesRegex(TypeError, "bounded tuples"):
            self.core.synthesize_program("bounded-input", unbounded(), ())
        self.assertEqual(consumed, [])

    def test_core_rejects_oversized_pbe_tuples_before_synthesis(self):
        from engine.pbe import Example, MAX_EXAMPLES_PER_SPLIT

        oversized = tuple(
            Example({"x": index}, index)
            for index in range(MAX_EXAMPLES_PER_SPLIT + 1)
        )
        with self.assertRaisesRegex(ValueError, "at most 2000 examples"):
            self.core.synthesize_program("oversized-input", oversized, ())

    def test_pbe_runs_through_research_core_and_persists_verified_artifacts(self):
        from engine.pbe import Example, SynthesisConfig

        training = (
            Example({"quantity": 1}, 2),
            Example({"quantity": 2}, 4),
            Example({"quantity": 3}, 6),
        )
        validation = (
            Example({"quantity": 7}, 14),
            Example({"quantity": 11}, 22),
        )
        execution = self.core.synthesize_program(
            "quantity doubling",
            training,
            validation,
            SynthesisConfig(max_cost=3),
        )

        self.assertTrue(execution.result.verified, execution.result.reason)
        self.assertIsNotNone(execution.result.program)
        artifact = self.store.get("pbe.synthesis", execution.artifact_id)
        self.assertEqual(artifact["schema"], "FRONTIER-PBE-SYNTHESIS-ARTIFACT-1")
        self.assertTrue(artifact["verified"])
        self.assertIsInstance(artifact["rendered_program"], str)
        from engine.pbe import evaluate
        self.assertEqual(
            evaluate(execution.result.program, {"quantity": 13}),
            26,
        )
        graph_node = self.core.graph_memory.get_node(execution.graph_node_id)
        self.assertEqual(graph_node.node_type, "program_synthesis")
        self.assertTrue(graph_node.content["verified"])
        self.assertEqual(graph_node.content["artifact_id"], execution.artifact_id)

    def test_research_core_persists_lean_pbe_proof_attempt(self):
        from engine.pbe import Expr

        program = Expr("add", (
            Expr("field", value=("x",)),
            Expr("field", value=("x",)),
        ))
        specification = Expr("mul", (
            Expr("const", value=2),
            Expr("field", value=("x",)),
        ))
        execution = self.core.prove_program_equivalence(
            "doubling identity",
            program,
            specification,
        )

        self.assertIn(execution["status"], {"proved", "backend_unavailable", "backend_error"})
        artifact = self.store.get("pbe.formal_proof", execution["artifact_id"])
        self.assertEqual(artifact["schema"], "FORESELL-PBE-FORMAL-PROOF-ARTIFACT-1")
        self.assertEqual(artifact["proof"]["schema"], "FORESELL-PBE-FORMAL-EQUIVALENCE-1")
        node = self.core.graph_memory.get_node(execution["graph_node_id"])
        self.assertEqual(
            node.node_type,
            "formal_program_proof" if execution["proved"] else "formal_proof_attempt",
        )
        self.assertEqual(node.content["artifact_id"], execution["artifact_id"])
        self.assertEqual(node.content["proved"], execution["proved"])

    def test_formal_proof_is_bound_to_the_exact_verified_synthesis_artifact(self):
        from unittest.mock import patch
        from engine.pbe import Example, Expr, SynthesisConfig

        synthesis = self.core.synthesize_program(
            "verified doubling",
            (Example({"x": 1}, 2), Example({"x": 2}, 4), Example({"x": 3}, 6)),
            (Example({"x": 7}, 14),),
            SynthesisConfig(max_cost=3),
        )
        self.assertTrue(synthesis.result.verified, synthesis.result.reason)
        program = synthesis.result.program
        specification = Expr("mul", (
            Expr("const", value=2), Expr("field", value=("x",)),
        ))
        proof = {
            "schema": "FORESELL-PBE-FORMAL-EQUIVALENCE-1",
            "backend": "lean4_mathlib", "status": "proved", "proved": True,
            "source_digest": "c" * 64, "field_bindings": {"x": "forsell_v0"},
            "proof": {
                "version": "Lean (version 4.15.0)",
                "execution_receipt": {
                    "receipt_sha256": "b" * 64,
                    "kernel_enforced_sandbox": False,
                },
            },
            "verification_scope": "Polynomial equivalence over Q.",
        }
        with patch("engine.pbe_formal.prove_pbe_equivalence", return_value=proof):
            execution = self.core.prove_program_equivalence(
                "verified doubling theorem", program, specification,
                related_synthesis_artifact_id=synthesis.artifact_id,
            )
        self.assertTrue(execution["proved"])
        proof_node = self.core.graph_memory.get_node(execution["graph_node_id"])
        self.assertEqual(
            proof_node.content["related_synthesis_artifact_id"],
            synthesis.artifact_id,
        )
        self.assertEqual(proof_node.content["execution_receipt_sha256"], "b" * 64)
        self.assertFalse(proof_node.content["kernel_enforced_sandbox"])
        proof_artifact = self.store.get("pbe.formal_proof", execution["artifact_id"])
        self.assertEqual(
            proof_artifact["proof"]["proof"]["execution_receipt"]["receipt_sha256"],
            "b" * 64,
        )

        mismatched_program = Expr("add", (
            Expr("field", value=("x",)), Expr("const", value=1),
        ))
        with self.assertRaisesRegex(ValueError, "must exactly match"):
            self.core.prove_program_equivalence(
                "mismatched program must not be linked as theorem",
                mismatched_program,
                specification,
                related_synthesis_artifact_id=synthesis.artifact_id,
            )

    def test_graph_memory_is_durable_by_default_across_core_restarts(self):
        database = self.store.storage_dir / "graph-memory.sqlite3"
        self.assertTrue(database.is_file())
        self.core._graph_memory.append_node(
            "persistent-workspace-knowledge",
            "research_note",
            {"title": "Durable Research Core memory", "statement": "persisted"},
        )
        self.core.close()

        reopened = ResearchIntelligenceCore(self.store)
        self.core = reopened
        node = reopened._graph_memory.get_node("persistent-workspace-knowledge")
        self.assertEqual(node.content["statement"], "persisted")
        self.assertTrue(reopened._graph_memory.verify_event_chain() == ())

    def test_open_workspace_persists_graph_and_artifacts_across_full_reopen(self):
        workspace = Path(self.temp.name) / "durable-workspace"
        first = ResearchIntelligenceCore.open_workspace(workspace)
        self.assertEqual(
            Path(first.workspace_path),
            workspace.resolve(),
        )
        first.graph_memory.append_node(
            "hadith-knowledge-1",
            "hadith_source",
            {"title": "Sahih al-Bukhari 5688", "status": "source_record"},
        )
        first.close()
        self.assertTrue((workspace / "graph-memory.sqlite3").is_file())
        self.assertTrue((workspace / "artifacts").is_dir())

        second = ResearchIntelligenceCore.open_workspace(workspace)
        node = second.graph_memory.get_node("hadith-knowledge-1")
        self.assertEqual(node.content["title"], "Sahih al-Bukhari 5688")
        self.assertEqual(second.graph_memory.verify_event_chain(), ())
        health = second.graph_memory.integrity_check()
        self.assertTrue(health["healthy"], health)
        self.assertEqual(health["counts"]["node_versions"], 1)
        self.assertEqual(
            Path(health["database_path"]),
            workspace / "graph-memory.sqlite3",
        )
        backup_path = workspace / "backups" / "graph-memory.sqlite3"
        self.assertEqual(
            Path(second.graph_memory.backup_to(backup_path)),
            backup_path,
        )
        backup_memory = GraphMemory(backup_path)
        self.assertEqual(
            backup_memory.get_node("hadith-knowledge-1").content["title"],
            "Sahih al-Bukhari 5688",
        )
        self.assertTrue(backup_memory.integrity_check()["healthy"])
        backup_memory.close()
        second.close()

    def test_hypothesis_context_preserves_graph_evidence_relationships(self):
        source_id = "a" * 64
        claim_id = "b" * 64
        self.core.graph_memory.append_node(source_id, "literature_source", {
            "title": "Glucose transporter membrane study",
            "uri": "https://example.org/glucose-transporter",
            "source_type": "journal_article",
            "source_artifact_id": source_id,
        })
        self.core.graph_memory.append_node(claim_id, "claim", {
            "statement": "Glucose transporter expression is associated with uptake.",
        })
        self.core.graph_memory.append_edge(
            "c" * 64,
            claim_id,
            source_id,
            "SUPPORTS",
            {"locator": "abstract, sentence 2", "rationale": "The record states an association."},
        )
        context = self.core.retrieve_knowledge_context(
            "glucose transporter expression uptake", limit=10, max_depth=1,
        )
        claim = next(item for item in context if item["node_id"] == claim_id)
        self.assertEqual(len(claim["relationships"]), 1)
        edge = claim["relationships"][0]
        self.assertEqual(edge["source_id"], claim_id)
        self.assertEqual(edge["target_id"], source_id)
        self.assertEqual(edge["relation"], "SUPPORTS")
        self.assertEqual(edge["properties"]["locator"], "abstract, sentence 2")
        self.assertEqual(edge["properties"]["rationale"], "The record states an association.")

    def test_scholar_opinion_is_persisted_with_unverified_interpretation_status(self):
        result = self.core.add_scholar_opinion(
            scholar="Named scholar",
            work="Named tafsir",
            position_summary="A bounded interpretation supplied for source review",
            source_uri="https://example.org/tafsir",
            edition="Verified edition metadata",
            locator="vol. 1, p. 20",
            disagreement_note="Other exegetes may differ",
        )
        self.assertTrue(result["graph_persisted"])
        self.assertFalse(result["text_verified"])
        self.assertEqual(
            result["position_status"],
            "user_attested_not_independently_verified",
        )
        node = self.core.graph_memory.get_node(result["graph_node_id"])
        self.assertEqual(node.node_type, "islamic_scholarly_interpretation")
        self.assertEqual(
            self.store.get(
                "research.islamic_scholar_opinion",
                result["source_artifact_id"],
            )["scholar"],
            "Named scholar",
        )
        context = self.core._knowledge_context_record(node)
        self.assertEqual(context["content"]["position_summary"], "A bounded interpretation supplied for source review")
        self.assertEqual(
            context["content"]["position_status"],
            "user_attested_not_independently_verified",
        )

    def test_environment_factory_requires_explicit_durable_workspace(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ValueError):
                ResearchIntelligenceCore.from_environment()

    def test_end_to_end_publishes_verified_bundle(self):
        provider = StaticProvider(sample_draft())
        execution = self.core.run(self.request, provider)
        self.assertEqual(provider.calls, 1)
        self.assertTrue(execution.verification.valid)
        self.assertEqual(execution.events[-1].stage.value, "published")
        self.assertEqual(len(execution.source_artifact_ids), 1)
        stored = self.store.get("research.bundle", execution.bundle_artifact_id)
        self.assertEqual(stored["schema"], "FRONTIER-RESEARCH-BUNDLE-1")
        self.assertEqual(len(stored["evidence_graph"]["links"]), 1)

    def test_identical_job_is_content_addressed_and_idempotent(self):
        first = self.core.run(self.request, StaticProvider(sample_draft()))
        second = self.core.run(self.request, StaticProvider(sample_draft()))
        self.assertEqual(first.bundle_artifact_id, second.bundle_artifact_id)

    def test_missing_evidence_fails_before_publication(self):
        draft = ResearchDraft(
            title="Invalid", summary="No evidence.",
            sources=sample_draft().sources,
            claims=(ClaimDraft(statement="Unsupported claim.", evidence=()),),
        )
        with self.assertRaises(ValueError):
            self.core.run(self.request, StaticProvider(draft))

    def test_invalid_source_reference_fails_closed(self):
        draft = ResearchDraft(
            title="Invalid", summary="Bad source index.",
            sources=sample_draft().sources,
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=7, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="No such source.",
            ),)),),
        )
        before = tuple(self.store.storage_dir.glob("art_*.json"))
        with self.assertRaisesRegex(ValueError, "references no supplied source"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(tuple(self.store.storage_dir.glob("art_*.json")), before)

    def test_provider_failure_is_attributed_to_acquisition_stage(self):
        class BrokenProvider:
            def research(self, request):
                raise OSError("provider unavailable")
        with self.assertRaises(ResearchExecutionError) as caught:
            self.core.run(self.request, BrokenProvider())
        self.assertEqual(caught.exception.stage.value, "draft_acquired")

    def test_empty_sources_are_rejected(self):
        draft = ResearchDraft(title="Empty", summary="Empty", sources=(), claims=())
        with self.assertRaises(ValueError):
            self.core.run(self.request, StaticProvider(draft))

    def test_oversize_request_is_rejected_before_provider_execution(self):
        provider = StaticProvider(sample_draft())
        request = ResearchRequest(
            question="q" * 16_385, scope="bounded", author="test",
            created_at="2026-12-05T00:00:00Z",
        )
        with self.assertRaisesRegex(ValueError, "request.question exceeds"):
            self.core.run(request, provider)
        self.assertEqual(provider.calls, 0)

    def test_oversize_source_is_rejected_before_any_artifact_write(self):
        draft = ResearchDraft(
            title="Oversize", summary="Source exceeds the per-source bound.",
            sources=(SourceMaterial(
                uri="urn:test:oversize", media_type="text/plain",
                captured_at="2026-12-05T00:00:00Z",
                content="x" * (2 * 1024 * 1024 + 1),
            ),),
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=0, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="The source supports the claim.",
            ),)),),
        )
        before = tuple(self.store.storage_dir.glob("art_*.json"))
        with self.assertRaisesRegex(ValueError, "exceeds"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(tuple(self.store.storage_dir.glob("art_*.json")), before)

    def test_non_scalar_unicode_is_rejected_before_artifact_write(self):
        draft = ResearchDraft(
            title="Invalid Unicode", summary="Invalid source bytes.",
            sources=(SourceMaterial(
                uri="urn:test:unicode", media_type="text/plain",
                captured_at="2026-12-05T00:00:00Z", content="bad" + chr(0xD800),
            ),),
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=0, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="A rationale.",
            ),)),),
        )
        before = tuple(self.store.storage_dir.glob("art_*.json"))
        with self.assertRaisesRegex(ValueError, "invalid Unicode"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(tuple(self.store.storage_dir.glob("art_*.json")), before)


if __name__ == "__main__":
    unittest.main()
