from __future__ import annotations

import os
import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore
from engine.core import ResearchIntelligenceCore
from engine.pbe import Example, Expr, SynthesisConfig


class PolynomialConjectureResearchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ContentAddressedArtifactStore(self.temp.name)
        self.core = ResearchIntelligenceCore(self.store)

    def tearDown(self):
        self.core.close()
        self.store.close()
        self.temp.cleanup()

    @staticmethod
    def square_specification():
        x = Expr("field", value=("x",))
        return Expr("mul", (x, x))

    def test_counterexample_guided_synthesis_reaches_a_kernel_checked_theorem(self):
        # One positive and one zero observation cannot distinguish x from x^2.
        # The deterministic exact search finds x=-2, rejects x, adds (-2, 4),
        # then synthesizes x*x and proves the universal polynomial identity.
        result = self.core.research_polynomial_conjecture(
            "square function from sparse observations",
            (Example({"x": 1}, 1),),
            (Example({"x": 0}, 0),),
            self.square_specification(),
            config=SynthesisConfig(
                max_cost=4,
                max_candidates=30_000,
                max_per_training_signature=64,
            ),
            max_iterations=4,
            max_counterexample_evaluations=25,
        )

        self.assertEqual(result["status"], "THEOREM_PROVED", result["termination_reason"])
        self.assertEqual(result["proof_method"], "lean4_mathlib_kernel"
                         if result["formal_proof_status"] == "proved"
                         else "independent_exact_polynomial_normalization")
        self.assertGreaterEqual(result["counterexamples_added"], 1)
        if os.environ.get("FORESELL_REQUIRE_LEAN") == "1":
            self.assertEqual(result["proof_method"], "lean4_mathlib_kernel")
            self.assertEqual(result["formal_proof_status"], "proved")
            self.assertEqual(len(result["execution_receipt_sha256"]), 64)
        self.assertTrue(result["theorem_statement"])
        self.assertIn("x", result["theorem_statement"])
        self.assertEqual(result["total_training_examples"], 2)
        self.assertTrue(result["artifact_id"])
        self.assertTrue(result["graph_node_id"])

        artifact = self.store.get("research.polynomial_cegis", result["artifact_id"])
        self.assertEqual(artifact["schema"], "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1")
        self.assertEqual(artifact["status"], "THEOREM_PROVED")
        self.assertTrue(artifact["exact_identity_certificate"]["identity"])
        self.assertEqual(
            artifact["exact_identity_certificate"]["status"],
            "proved_by_exact_normalization",
        )

        graph_node = self.core.graph_memory.get_node(result["graph_node_id"])
        self.assertEqual(graph_node.node_type, "polynomial_research_run")
        self.assertEqual(graph_node.content["status"], "THEOREM_PROVED")
        self.assertEqual(
            graph_node.content["counterexamples_added"],
            result["counterexamples_added"],
        )
        counterexamples = self.core.graph_memory.list_nodes(
            node_type="polynomial_counterexample",
        )
        self.assertGreaterEqual(len(counterexamples), 1)
        self.assertEqual(self.core.graph_memory.verify_event_chain(), ())

        # The result is explicit that the mathematical theorem does not certify
        # the modelling assumption or turn finite observations into empirical truth.
        self.assertIn("does not prove that the supplied specification models", result["what_was_not_proved"])

    def test_single_iteration_returns_a_real_exact_counterexample_not_a_false_theorem(self):
        result = self.core.research_polynomial_conjecture(
            "incomplete square candidate search",
            (Example({"x": 1}, 1),),
            (Example({"x": 0}, 0),),
            self.square_specification(),
            config=SynthesisConfig(max_cost=4, max_candidates=30_000),
            max_iterations=1,
            max_counterexample_evaluations=25,
        )
        self.assertEqual(result["status"], "COUNTEREXAMPLE_FOUND_BUDGET_EXHAUSTED")
        self.assertFalse(result["proof_method"])
        witness = result["iterations"][0]["counterexample"]
        self.assertIsInstance(witness, dict)
        self.assertNotEqual(witness["actual"], witness["expected"])
        self.assertEqual(witness["verification"], "exact_rational_evaluation")
        self.assertIsNone(result["theorem_statement"])
        self.assertIsNotNone(result["conjecture_statement"])
        graph_node = self.core.graph_memory.get_node(result["graph_node_id"])
        self.assertEqual(graph_node.content["status"], "COUNTEREXAMPLE_FOUND_BUDGET_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
