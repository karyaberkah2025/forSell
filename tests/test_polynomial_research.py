from __future__ import annotations

import os
import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.core import ResearchIntelligenceCore
from engine.pbe import Example, Expr, SynthesisConfig
from engine.polynomial_research import parse_polynomial_conjecture_request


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

    @staticmethod
    def square_request_payload():
        return {
            "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
            "name": "square function from sparse observations",
            "training_examples": [
                {"input": {"x": 1}, "output": 1},
            ],
            "validation_examples": [
                {"input": {"x": 0}, "output": 0},
            ],
            "specification": {
                "op": "mul",
                "args": [
                    {"op": "field", "value": ["x"]},
                    {"op": "field", "value": ["x"]},
                ],
            },
            "config": {
                "max_cost": 4,
                "max_candidates": 30000,
                "max_per_training_signature": 64,
            },
            "max_iterations": 4,
            "max_counterexample_evaluations": 25,
        }

    def test_strict_polynomial_conjecture_request_parser(self):
        request = parse_polynomial_conjecture_request(self.square_request_payload())
        self.assertEqual(request.name, "square function from sparse observations")
        self.assertEqual(request.training_examples, (Example({"x": 1}, 1),))
        self.assertEqual(request.validation_examples, (Example({"x": 0}, 0),))
        self.assertEqual(request.specification, self.square_specification())
        self.assertEqual(request.max_iterations, 4)
        self.assertEqual(request.max_counterexample_evaluations, 25)
        self.assertEqual(
            request.to_payload()["schema"],
            "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
        )

        invalid_output = self.square_request_payload()
        invalid_output["training_examples"][0]["output"] = True
        with self.assertRaisesRegex(ValueError, "exact integer"):
            parse_polynomial_conjecture_request(invalid_output)

        unsupported_op = self.square_request_payload()
        unsupported_op["specification"] = {"op": "div", "args": []}
        with self.assertRaisesRegex(ValueError, "only field"):
            parse_polynomial_conjecture_request(unsupported_op)

        unsupported_field = self.square_request_payload()
        unsupported_field["unexpected"] = "field"
        with self.assertRaisesRegex(ValueError, "unsupported fields"):
            parse_polynomial_conjecture_request(unsupported_field)

        oversized_integer = self.square_request_payload()
        oversized_integer["training_examples"][0]["input"]["x"] = 2 ** 13001
        with self.assertRaisesRegex(ValueError, "exact integer"):
            parse_polynomial_conjecture_request(oversized_integer)

        oversized_constant = self.square_request_payload()
        oversized_constant["specification"] = {
            "op": "add",
            "args": [
                {"op": "const", "value": 2 ** 13001},
                {"op": "field", "value": ["x"]},
            ],
        }
        with self.assertRaisesRegex(ValueError, "bounded exact integers"):
            parse_polynomial_conjecture_request(oversized_constant)

        oversized_work = self.square_request_payload()
        oversized_work["training_examples"] = [
            {"input": {"x": index}, "output": index * index}
            for index in range(100)
        ]
        oversized_work["validation_examples"] = [
            {"input": {"x": index + 100}, "output": (index + 100) ** 2}
            for index in range(100)
        ]
        oversized_work["max_iterations"] = 8
        with self.assertRaisesRegex(ValueError, "candidate-example budget"):
            parse_polynomial_conjecture_request(oversized_work)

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
        self.assertEqual(
            result["research_delta"]["RETRACTED"][0]["status"],
            "RETRACTED_BY_EXACT_COUNTEREXAMPLE",
        )
        self.assertEqual(
            result["research_delta"]["CHANGED"][0]["from"],
            "x",
        )
        self.assertEqual(
            result["research_delta"]["CHANGED"][0]["to"],
            "mul(x, x)",
        )
        self.assertTrue(any(
            item["kind"] == "formal_theorem"
            for item in result["research_delta"]["NEW"]
        ))
        self.assertFalse(
            result["research_delta"]["UNCHANGED"][1]["used_to_generate_candidates"]
        )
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

    def test_required_tcb_math_rejects_malformed_attestation_digest(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        class FakeExecutor:
            def execute(self, _source, _payload):
                return SimpleNamespace(result=SimpleNamespace(
                    execution_status="EXITED",
                    exit_code=0,
                    timed_out=False,
                    output_limit_exceeded=False,
                    isolation_status="VERIFIED",
                    termination_verified=True,
                    cgroup_removed=True,
                    cleanup_error=None,
                    tcb_attestation_artifact_id="z" * 64,
                    stdout=b"{}",
                ))

        with patch(
            "engine.lane_p.LanePExecutor.from_host",
            return_value=FakeExecutor(),
        ):
            with self.assertRaisesRegex(RuntimeError, "complete verified TCB execution"):
                from engine.polynomial_research import _run_tcb_polynomial_verifier
                _run_tcb_polynomial_verifier(
                    SimpleNamespace(artifact_store=object()),
                    {"op": "var", "name": "x"},
                    {"op": "var", "name": "x"},
                )

    def test_required_tcb_math_fails_closed_without_external_tcb(self):
        from unittest.mock import patch

        with patch.dict(os.environ, {"FORESELL_REQUIRE_TCB_MATH": "1"}):
            result = self.core.research_polynomial_conjecture(
                "square theorem requires aSelf TCB",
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
        self.assertEqual(result["status"], "TCB_UNAVAILABLE")
        self.assertIsNone(result["theorem_statement"])
        self.assertEqual(result["execution_requirement"], "aSelf_TCB_Lane_P_required")
        self.assertTrue(result["tcb_executions"])
        self.assertEqual(result["tcb_executions"][-1]["status"], "UNAVAILABLE")
        self.assertIn(
            "did not complete with a verified attestation",
            result["what_was_not_proved"],
        )

    def test_polynomial_research_links_back_to_the_completed_hypothesis_run(self):
        hypothesis_summary = {
            "schema": "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1",
            "run_id": "h" * 64,
            "question": "Investigate a polynomial relation from supplied data",
        }
        hypothesis_artifact_id = self.store.put(
            "research.agent_run", canonicalize_to_bytes(hypothesis_summary),
        )
        hypothesis_node_id = "research-run:" + "h" * 64
        self.core.graph_memory.append_node(
            hypothesis_node_id,
            "hypothesis_research_run",
            {"artifact_id": hypothesis_artifact_id, "status": "completed"},
        )
        result = self.core.research_polynomial_conjecture(
            "linked square conjecture",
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
            related_hypothesis_run_node_id=hypothesis_node_id,
            related_hypothesis_artifact_id=hypothesis_artifact_id,
        )
        self.assertEqual(result["status"], "THEOREM_PROVED", result["termination_reason"])
        self.assertEqual(result["related_hypothesis_run_node_id"], hypothesis_node_id)
        self.assertEqual(result["related_hypothesis_artifact_id"], hypothesis_artifact_id)
        edges = self.core.graph_memory.neighbors(
            result["graph_node_id"], relation="EXTENDS_HYPOTHESIS_RESEARCH",
        )
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].target_id, hypothesis_node_id)
        self.assertEqual(self.core.graph_memory.verify_event_chain(), ())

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
        self.assertFalse(any(
            item.get("kind") == "formal_theorem"
            for item in result["research_delta"]["NEW"]
        ))
        self.assertTrue(result["research_delta"]["RETRACTED"])
        graph_node = self.core.graph_memory.get_node(result["graph_node_id"])
        self.assertEqual(graph_node.content["status"], "COUNTEREXAMPLE_FOUND_BUDGET_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
