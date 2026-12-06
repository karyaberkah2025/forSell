from __future__ import annotations

from decimal import Decimal, localcontext
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.decimal_linear_algebra import (
    DecimalLinearAlgebraError,
    decimal_matrix_multiply,
    decimal_solve_linear_system,
)
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
from engine.graph_memory import GraphMemory


class HighPrecisionDecimalMatrixTests(unittest.TestCase):
    def test_matrix_product_preserves_more_than_binary64_precision(self):
        left = "1." + "1" * 999
        right = "1." + "2" * 999
        result = decimal_matrix_multiply(
            {"left": [[left]], "right": [[right]]},
            precision=1_500,
        )
        with localcontext() as context:
            context.prec = 1_500
            expected = Decimal(left) * Decimal(right)
        self.assertEqual(result["matrix"], [[expected]])
        self.assertEqual(result["precision"], 1_500)
        self.assertEqual(result["numeric_domain"], "arbitrary_precision_base_10")

    def test_maximum_13000_digit_context_is_accepted(self):
        result = decimal_matrix_multiply(
            {"left": [["1.00000000000000000001"]], "right": [["3"]]},
            precision=13_000,
        )
        self.assertEqual(
            result["matrix"][0][0], Decimal("3.00000000000000000003")
        )

    def test_decimal_gaussian_solver_returns_solution_and_residual(self):
        result = decimal_solve_linear_system(
            {
                "matrix": [["3", "1"], ["1", "2"]],
                "vector": ["1", "1"],
            },
            precision=120,
        )
        self.assertLessEqual(abs(result["solution"][0] - Decimal("0.2")), Decimal("1e-119"))
        self.assertLessEqual(abs(result["solution"][1] - Decimal("0.4")), Decimal("1e-119"))
        self.assertLessEqual(result["residual_linf"], Decimal("1e-119"))
        self.assertTrue(result["residual_checked"])
        self.assertEqual(result["precision"], 120)

    def test_nonterminating_solution_uses_declared_precision(self):
        result = decimal_solve_linear_system(
            {
                "matrix": [["3", "0"], ["0", "1"]],
                "vector": ["1", "1"],
            },
            precision=100,
        )
        self.assertEqual(len(result["solution"][0].as_tuple().digits), 100)
        self.assertLessEqual(result["residual_linf"], Decimal("1e-99"))

    def test_singular_invalid_and_over_budget_inputs_are_rejected(self):
        with self.assertRaises(DecimalLinearAlgebraError):
            decimal_solve_linear_system(
                {
                    "matrix": [["1", "2"], ["2", "4"]],
                    "vector": ["3", "6"],
                }
            )
        with self.assertRaises(DecimalLinearAlgebraError):
            decimal_matrix_multiply(
                {"left": [["1"]], "right": [["2"]]},
                precision=13_001,
            )
        with self.assertRaises(DecimalLinearAlgebraError):
            decimal_matrix_multiply(
                {"left": [["NaN"]], "right": [["2"]]},
            )
        with self.assertRaises(DecimalLinearAlgebraError):
            decimal_matrix_multiply(
                {
                    "left": [["1"] * 64 for _ in range(64)],
                    "right": [["1"] * 64 for _ in range(64)],
                }
            )


class HighPrecisionDecimalRunnerTests(unittest.TestCase):
    def test_decimal_matrix_methods_use_isolated_worker_and_graph_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    runner = ExperimentRunner(store, memory)
                    payloads = (
                        (
                            "math.decimal_matrix_multiply.v1",
                            {
                                "left": [["1." + "3" * 119]],
                                "right": [["3"]],
                            },
                            {"precision": 160},
                            "matrix",
                        ),
                        (
                            "math.decimal_solve_linear_system.v1",
                            {
                                "matrix": [["3", "1"], ["1", "2"]],
                                "vector": ["1", "1"],
                            },
                            {"precision": 160},
                            "solution",
                        ),
                    )
                    for method, payload, parameters, output_key in payloads:
                        input_id = store.put(
                            "experiment.input", canonicalize_to_bytes(payload)
                        )
                        execution = runner.run(ExperimentRequest(
                            name="high precision Decimal matrix experiment",
                            method=method,
                            inputs=(ArtifactReference("experiment.input", input_id),),
                            parameters=parameters,
                        ))
                        self.assertEqual(execution.status, "succeeded", execution.error)
                        self.assertIn(output_key, execution.result)
                        receipt = store.get(
                            "experiment.execution", execution.execution_artifact_id
                        )
                        self.assertTrue(receipt["worker_isolation"]["isolated"])
                        self.assertTrue(execution.graph_persisted, execution.graph_error)
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
