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
)


class DeterministicResearchProvider:
    """Test double for the provider contract; no model output is presented as evidence."""

    def __init__(self, *, invalid_method: bool = False):
        self.invalid_method = invalid_method
        self.calls = []

    def propose_hypotheses(self, request, knowledge_context):
        self.calls.append("propose")
        return (HypothesisDraft(
            title="Mean of the supplied dataset",
            statement="The arithmetic mean of [1, 2, 3, 4, 5] is exactly 3.",
            rationale="A deterministic arithmetic claim with a falsifiable result.",
            predictions=("The descriptive statistics method reports mean equal to 3.",),
            falsification_conditions=("A verified result differs from 3.",),
        ),)

    def design_experiments(self, request, hypotheses, observations, available_methods, iteration):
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
        self.calls.append("critique")
        return tuple(HypothesisCritique(
            hypothesis_id=item["hypothesis_id"],
            weaknesses=("The result only concerns this fixed input vector.",),
            alternative_explanations=("An incorrect input artifact would change the question.",),
            discriminating_tests=("Repeat with independent data and compare the protocol digest.",),
        ) for item in hypotheses)

    def revise_hypotheses(self, request, hypotheses, assessments, critiques, observations, iteration):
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
                question="Is the arithmetic mean of the supplied vector equal to 3?",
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
        self.assertEqual(len(self.core.graph_memory.list_nodes("research_hypothesis")), 1)
        self.assertEqual(
            len(self.core.graph_memory.list_nodes("research_hypothesis_observation")),
            1,
        )
        self.assertEqual(self.core.graph_memory.verify_event_chain(), ())
        self.assertEqual(self.core.graph_memory.verify_projection(), ())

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


if __name__ == "__main__":
    unittest.main()
