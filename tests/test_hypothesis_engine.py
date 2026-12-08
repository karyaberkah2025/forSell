from __future__ import annotations

import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore
from engine.core import ResearchIntelligenceCore
from engine.hypothesis_engine import (
    ExperimentPlan,
    HypothesisAssessment,
    HypothesisCritique,
    HypothesisDraft,
    HypothesisResearchError,
    HypothesisResearchRequest,
    HypothesisResearchEngine,
)


class DeterministicResearchProvider:
    """Test double for the provider contract; no model output is presented as evidence."""

    def __init__(self, *, invalid_method: bool = False):
        self.invalid_method = invalid_method
        self.calls = []
        self.domain_contexts = []

    def metadata(self):
        return {
            "mode": "single",
            "provider": "deterministic-test-provider",
            "model": "fixture-v1",
            "endpoint": "https://provider.example.invalid",
        }

    def propose_hypotheses(self, request, knowledge_context):
        self.domain_contexts.append(request.domain_context)
        self.calls.append("propose")
        return (HypothesisDraft(
            title="Mean of the supplied dataset",
            statement="The arithmetic mean of [1, 2, 3, 4, 5] is exactly 3.",
            rationale="A deterministic arithmetic claim with a falsifiable result.",
            predictions=("The descriptive statistics method reports mean equal to 3.",),
            falsification_conditions=("A verified result differs from 3.",),
        ),)

    def design_experiments(self, request, hypotheses, observations, available_methods, iteration):
        self.domain_contexts.append(request.domain_context)
        self.calls.append("design")
        return (ExperimentPlan(
            name="Check arithmetic mean",
            method="unknown.method.v1" if self.invalid_method else "statistics.descriptive.v1",
            input_payload={"values": [1, 2, 3, 4, 5]},
            parameters={},
            hypothesis_ids=(hypotheses[0]["hypothesis_id"],),
            rationale="Use an independently executed registered statistic.",
        ),)

    def evaluate_results(self, request, hypotheses, observations, iteration):
        self.domain_contexts.append(request.domain_context)
        self.calls.append("evaluate")
        return tuple(HypothesisAssessment(
            hypothesis_id=item["hypothesis_id"],
            status="supported_by_computation",
            rationale="The isolated runner returned mean 3.0 on the specified inputs.",
            confidence=1.0,
            observation_ids=tuple(
                observation["observation_id"] for observation in observations
            ),
        ) for item in hypotheses)

    def adversarial_critique(self, request, hypotheses, observations, assessments, iteration):
        self.domain_contexts.append(request.domain_context)
        self.calls.append("critique")
        return tuple(HypothesisCritique(
            hypothesis_id=item["hypothesis_id"],
            weaknesses=("The result only concerns this fixed input vector.",),
            alternative_explanations=("An incorrect input artifact would change the question.",),
            discriminating_tests=("Repeat with independent data and compare the protocol digest.",),
        ) for item in hypotheses)

    def revise_hypotheses(self, request, hypotheses, assessments, critiques, observations, iteration):
        self.domain_contexts.append(request.domain_context)
        self.calls.append("revise")
        return ()


class HypothesisResearchEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ContentAddressedArtifactStore(self.temp.name)
        self.core = ResearchIntelligenceCore(self.store)

    def tearDown(self):
        self.core.close()
        self.store.close()
        self.temp.cleanup()

    def test_end_to_end_hypothesis_cycle_executes_and_persists_provenance(self):
        provider = DeterministicResearchProvider()
        result = self.core.run_hypothesis_research(
            HypothesisResearchRequest(
                question="Mathematics: is the arithmetic mean of the supplied vector equal to 3?",
                scope="Only the fixed input vector [1, 2, 3, 4, 5].",
                created_at="2026-12-06T00:00:00Z",
            ),
            provider,
            max_iterations=2,
        )
        self.assertEqual(result.iteration_count, 1)
        self.assertEqual(result.observation_count, 1)
        self.assertEqual(result.termination_reason, "no_new_falsifiable_hypotheses")
        self.assertEqual(result.evidence_level, "computational")
        self.assertEqual(result.empirical_validation, "not_performed")
        self.assertEqual(result.provider_metadata["provider"], "deterministic-test-provider")
        self.assertEqual(len(provider.domain_contexts), 5)
        self.assertTrue(all(context["schema"] == "FORESELL-RESEARCH-DOMAIN-PROFILES-1"
                            for context in provider.domain_contexts))
        mathematics = next(
            item for item in provider.domain_contexts[0]["domains"]
            if item["domain_id"] == "mathematics"
        )
        self.assertIn("math.proof.polynomial_identity.v1", mathematics["executable_methods"])
        self.assertEqual(result.domain_context, provider.domain_contexts[0])
        self.assertIn("math.proof.lean4_mathlib.v1", result.available_methods)
        self.assertEqual(
            self.core.graph_memory.get_node("research-run:" + result.run_id).content["status"],
            "completed",
        )
        self.assertEqual(result.assessments[0].status, "supported_by_computation")
        self.assertEqual(
            provider.calls,
            ["propose", "design", "evaluate", "critique", "revise"],
        )

        artifact = self.store.get("research.agent_run", result.artifact_id)
        self.assertEqual(artifact["schema"], "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1")
        self.assertEqual(artifact["observation_count"], 1)
        self.assertEqual(artifact["assessment_count"], 1)
        self.assertEqual(artifact["critique_count"], 1)
        self.assertEqual(artifact["empirical_validation"], "not_performed")
        self.assertEqual(artifact["provider_metadata"], result.provider_metadata)
        self.assertEqual(
            self.core.graph_memory.get_node("research-run:" + result.run_id).content["provider_metadata"],
            result.provider_metadata,
        )
        self.assertEqual(len(self.core.graph_memory.list_nodes("research_hypothesis")), 1)
        self.assertEqual(
            len(self.core.graph_memory.list_nodes("research_hypothesis_observation")),
            1,
        )
        self.assertEqual(self.core.graph_memory.verify_event_chain(), ())
        self.assertEqual(self.core.graph_memory.verify_projection(), ())

    def test_initial_provider_failure_is_persisted_as_a_failed_research_run(self):
        class ProposalFailureProvider(DeterministicResearchProvider):
            def propose_hypotheses(self, request, knowledge_context):
                self.calls.append("propose")
                raise RuntimeError("provider transport failed")

        with self.assertRaisesRegex(HypothesisResearchError, "initial hypothesis proposal failed"):
            self.core.run_hypothesis_research(
                HypothesisResearchRequest(
                    question="Investigate a provider failure path.",
                    scope="Initial proposal stage only.",
                ),
                ProposalFailureProvider(),
            )
        failed = self.core.graph_memory.list_nodes("hypothesis_research_run")
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0].content["status"], "failed")
        self.assertEqual(failed[0].content["failure_type"], "HypothesisResearchError")
        self.assertIn("provider transport failed", failed[0].content["failure_message"])

    def test_agent_rejects_provider_plan_with_unregistered_code_method(self):
        provider = DeterministicResearchProvider(invalid_method=True)
        with self.assertRaises(HypothesisResearchError):
            self.core.run_hypothesis_research(
                HypothesisResearchRequest(
                    question="Check a bounded arithmetic claim.",
                    scope="A single deterministic vector.",
                ),
                provider,
            )
        failed_runs = self.core.graph_memory.list_nodes("hypothesis_research_run")
        self.assertTrue(failed_runs)
        self.assertEqual(failed_runs[-1].content["status"], "failed")

    def test_agent_requires_complete_assessment_and_adversarial_critique(self):
        class IncompleteProvider(DeterministicResearchProvider):
            def evaluate_results(self, request, hypotheses, observations, iteration):
                return ()

        with self.assertRaises(HypothesisResearchError):
            self.core.run_hypothesis_research(
                HypothesisResearchRequest(
                    question="Check a bounded arithmetic claim.",
                    scope="A single deterministic vector.",
                ),
                IncompleteProvider(),
            )



    def test_hypothesis_run_persists_versioned_prior_knowledge_provenance(self):
        prior = self.core.graph_memory.append_node(
            "prior-research-note", "obsidian_note_version",
            {"title": "Prior statistics note", "body": "Mean and variance definitions"},
        )
        provider = DeterministicResearchProvider()
        result = self.core.run_hypothesis_research(
            HypothesisResearchRequest(
                question="Check a bounded arithmetic claim.",
                scope="Use prior statistics knowledge as context.",
            ),
            provider,
            max_iterations=1,
        )
        run_node = self.core.graph_memory.get_node("research-run:" + result.run_id)
        self.assertEqual(run_node.content["prior_knowledge_refs"], [{
            "node_id": prior.node_id,
            "version": prior.version,
            "node_type": prior.node_type,
        }])
        edges = self.core.graph_memory.neighbors(
            "research-run:" + result.run_id, "USES_PRIOR_KNOWLEDGE",
        )
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].target_id, prior.node_id)
        self.assertEqual(edges[0].properties["context_version"], prior.version)
        artifact = self.store.get("research.agent_run", result.artifact_id)
        self.assertEqual(artifact["prior_knowledge_refs"], run_node.content["prior_knowledge_refs"])

    def test_hypothesis_citations_must_resolve_and_are_linked_in_graph_memory(self):
        source_id = "c" * 64
        self.core.graph_memory.append_node(
            source_id,
            "literature_source",
            {
                "title": "A cited source",
                "abstract": "Source metadata for a test claim.",
                "uri": "https://example.invalid/source",
            },
        )

        class CitingProvider(DeterministicResearchProvider):
            def propose_hypotheses(self, request, knowledge_context):
                self.calls.append("propose")
                return (HypothesisDraft(
                    title="Mean claim with source",
                    statement="The mean of [1, 2, 3, 4, 5] is exactly 3.",
                    rationale="A cited hypothesis with an independently executable prediction.",
                    predictions=("The registered method reports 3.",),
                    falsification_conditions=("A result other than 3 is returned.",),
                    source_ids=(source_id,),
                ),)

        result = self.core.run_hypothesis_research(
            HypothesisResearchRequest(
                question="Check a cited arithmetic claim.",
                scope="A single finite data vector.",
            ),
            CitingProvider(),
        )
        hypothesis_id = result.hypothesis_ids[0]
        edges = self.core.graph_memory.neighbors(hypothesis_id, "CITES_SOURCE_RECORD")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].target_id, source_id)

    def test_persisted_scholar_opinion_has_a_citable_source_record(self):
        opinion = self.core.add_scholar_opinion(
            scholar="Test Scholar",
            work="Test Work",
            position_summary="A user-attributed interpretive position for citation-path testing.",
            source_uri="https://example.org/test-work",
            edition="Test edition",
            locator="volume 1, page 10",
        )
        source_id = opinion["source_artifact_id"]
        source_node = self.core.graph_memory.get_node(source_id)
        self.assertEqual(source_node.node_type, "literature_source")
        self.assertEqual(source_node.content["text_verified"], False)

        class ScholarCitingProvider(DeterministicResearchProvider):
            def propose_hypotheses(self, request, knowledge_context):
                self.calls.append("propose")
                return (HypothesisDraft(
                    title="A textual-source-motivated hypothesis",
                    statement="The arithmetic mean of [1, 2, 3, 4, 5] is exactly 3.",
                    rationale="The scholarly source is a research citation, not empirical validation.",
                    predictions=("The registered method reports mean equal to 3.",),
                    falsification_conditions=("A verified result differs from 3.",),
                    source_ids=(source_id,),
                ),)

        result = self.core.run_hypothesis_research(
            HypothesisResearchRequest(
                question="Test the citation path from an Islamic scholarly record.",
                scope="Bounded arithmetic example; textual source is only a research reference.",
            ),
            ScholarCitingProvider(),
            max_iterations=1,
        )
        hypothesis = self.core.graph_memory.get_node(result.hypothesis_ids[0])
        self.assertEqual(hypothesis.node_type, "research_hypothesis")
        self.assertEqual(
            len(self.core.graph_memory.neighbors(result.hypothesis_ids[0], "CITES_SOURCE_RECORD")),
            1,
        )


    def test_assessment_cannot_borrow_successful_observation_from_another_hypothesis(self):
        first_hypothesis = "a" * 64
        second_hypothesis = "b" * 64
        observation_id = "c" * 64
        observations = {
            observation_id: {
                "observation_id": observation_id,
                "status": "succeeded",
                "hypothesis_ids": [first_hypothesis],
            }
        }
        assessments = (
            HypothesisAssessment(
                hypothesis_id=first_hypothesis,
                status="supported_by_computation",
                rationale="This observation was designed to test the first hypothesis.",
                confidence=1.0,
                observation_ids=(observation_id,),
            ),
            HypothesisAssessment(
                hypothesis_id=second_hypothesis,
                status="supported_by_computation",
                rationale="Deliberately attempts to borrow the first hypothesis observation.",
                confidence=1.0,
                observation_ids=(observation_id,),
            ),
        )
        with self.assertRaisesRegex(
            HypothesisResearchError, "did not test this hypothesis",
        ):
            HypothesisResearchEngine._validate_assessments(
                assessments,
                {first_hypothesis, second_hypothesis},
                observations,
            )

    def test_assessment_rejects_duplicate_observation_ids(self):
        with self.assertRaisesRegex(ValueError, "unique SHA-256"):
            HypothesisAssessment(
                hypothesis_id="a" * 64,
                status="inconclusive",
                rationale="Duplicate observation IDs are ambiguous.",
                confidence=0.5,
                observation_ids=("b" * 64, "b" * 64),
            )

    def test_experiment_plan_rejects_duplicate_hypothesis_links(self):
        with self.assertRaisesRegex(ValueError, "unique SHA-256"):
            ExperimentPlan(
                name="Duplicate links",
                method="statistics.descriptive.v1",
                input_payload={"values": [1, 2]},
                parameters={},
                hypothesis_ids=("a" * 64, "a" * 64),
            )

    def test_initial_hypotheses_reject_duplicate_statements(self):
        duplicate = HypothesisDraft(
            title="Same claim",
            statement="The same hypothesis statement.",
            rationale="Duplicated deliberately.",
            predictions=("A measurable prediction.",),
            falsification_conditions=("A measurable falsifier.",),
        )
        with self.assertRaisesRegex(HypothesisResearchError, "duplicate hypothesis statements"):
            HypothesisResearchEngine._validate_hypotheses((duplicate, duplicate))

    def test_failed_computational_run_cannot_be_assessed_as_support(self):
        class FailedExperimentProvider(DeterministicResearchProvider):
            def design_experiments(self, request, hypotheses, observations, available_methods, iteration):
                self.calls.append("design")
                return (ExperimentPlan(
                    name="Singular rational inverse must fail",
                    method="math.rational_inverse.v1",
                    input_payload={"matrix": [["1", "2"], ["2", "4"]]},
                    parameters={},
                    hypothesis_ids=(hypotheses[0]["hypothesis_id"],),
                    rationale="The singular matrix is a deliberate negative control.",
                ),)

        with self.assertRaises(HypothesisResearchError):
            self.core.run_hypothesis_research(
                HypothesisResearchRequest(
                    question="Can an exact inverse be returned for a singular matrix?",
                    scope="The fixed 2x2 rational matrix.",
                ),
                FailedExperimentProvider(),
            )


    def test_hypothesis_research_report_is_published_and_linked_to_graph_memory(self):
        from pathlib import Path
        from engine.obsidian_vault import ObsidianVault

        vault_root = Path(self.temp.name) / "vault"
        vault_root.mkdir()
        vault = ObsidianVault(vault_root, self.core.graph_memory)
        core = ResearchIntelligenceCore(
            self.store, graph_memory=self.core.graph_memory, obsidian_vault=vault,
        )
        result = core.run_hypothesis_research(
            HypothesisResearchRequest(
                question="Is the arithmetic mean of [1, 2, 3, 4, 5] equal to 3?",
                scope="Only the fixed input vector.",
            ),
            DeterministicResearchProvider(),
            max_iterations=1,
        )

        relative = "hypotheses/" + result.run_id[:20] + ".md"
        self.assertEqual(result.published_note_path, relative)
        self.assertEqual(result.to_dict()["published_note_path"], relative)
        report = vault_root / relative
        self.assertTrue(report.is_file())
        report_text = report.read_text(encoding="utf-8")
        self.assertIn(result.artifact_id, report_text)
        self.assertIn("Provider assessments are recorded interpretations", report_text)
        self.assertIn("Reasoning provider provenance", report_text)
        self.assertIn("deterministic-test-provider", report_text)
        self.assertIn("not_performed", report_text)
        note_id = vault._note_id(relative)
        edges = self.core.graph_memory.neighbors(note_id, "DOCUMENTS_RESEARCH_RUN")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].target_id, "research-run:" + result.run_id)
        self.assertEqual(edges[0].properties["artifact_id"], result.artifact_id)
        self.assertEqual(self.core.graph_memory.verify_event_chain(), ())
        self.assertEqual(self.core.graph_memory.verify_projection(), ())

if __name__ == "__main__":
    unittest.main()
