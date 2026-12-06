from __future__ import annotations

from fractions import Fraction
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.dimensional_analysis import (
    DimensionalAnalysisError,
    evaluate_quantity_expression,
)
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
from engine.graph_memory import GraphMemory


def quantity(value: str, unit: str) -> dict:
    return {"op": "quantity", "value": value, "unit": unit}


def binary(op: str, left: dict, right: dict) -> dict:
    return {"op": op, "args": [left, right]}


class ExactDimensionalAnalysisTests(unittest.TestCase):
    def test_addition_converts_compatible_units_exactly_to_si(self):
        expression = binary(
            "add",
            quantity("1.5", "km"),
            quantity("500", "m"),
        )
        result = evaluate_quantity_expression(expression)
        self.assertEqual(result["value_si"], Fraction(2000))
        self.assertEqual(result["si_unit"], "m")
        self.assertEqual(result["dimension_vector"]["length"], 1)
        self.assertTrue(result["exact"])

    def test_derived_force_dimension_is_computed_from_base_units(self):
        mass = quantity("2", "kg")
        distance = quantity("3", "m")
        duration_squared = {
            "op": "pow", "base": quantity("1", "s"), "exponent": 2,
        }
        expression = binary(
            "div",
            binary("mul", mass, distance),
            duration_squared,
        )
        result = evaluate_quantity_expression(expression)
        self.assertEqual(result["value_si"], Fraction(6))
        self.assertEqual(result["si_unit"], "m*kg/s^2")
        self.assertEqual(result["dimension_vector"], {
            "length": 1,
            "mass": 1,
            "time": -2,
            "electric_current": 0,
            "thermodynamic_temperature": 0,
            "amount_of_substance": 0,
            "luminous_intensity": 0,
        })

    def test_incompatible_addition_is_rejected(self):
        expression = binary("add", quantity("1", "m"), quantity("1", "s"))
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression(expression)

    def test_unknown_units_floats_and_division_by_zero_are_rejected(self):
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression(quantity("20", "degree_celsius"))
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression(quantity(0.1, "m"))
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression(binary(
                "div", quantity("1", "m"), quantity("0", "s")
            ))

    def test_dimension_exponents_and_ast_growth_are_bounded(self):
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression({
                "op": "pow", "base": quantity("1", "m"), "exponent": 33,
            })
        nested = quantity("1", "m")
        for _ in range(40):
            nested = binary("mul", nested, quantity("1", "m"))
        with self.assertRaises(DimensionalAnalysisError):
            evaluate_quantity_expression(nested)


class DimensionalAnalysisRunnerTests(unittest.TestCase):
    def test_registered_method_executes_in_isolated_worker_and_persists_exact_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    runner = ExperimentRunner(store, memory)
                    input_id = store.put(
                        "experiment.input",
                        canonicalize_to_bytes({
                            "expression": binary(
                                "add",
                                quantity("1", "km"),
                                quantity("250", "m"),
                            )
                        }),
                    )
                    execution = runner.run(ExperimentRequest(
                        name="exact SI conversion",
                        method="science.quantity.evaluate.v1",
                        inputs=(ArtifactReference("experiment.input", input_id),),
                        parameters={},
                    ))
                    self.assertEqual(execution.status, "succeeded", execution.error)
                    self.assertEqual(execution.result["value_si"], Fraction(1250))
                    receipt = store.get("experiment.execution", execution.execution_artifact_id)
                    self.assertTrue(receipt["worker_isolation"]["isolated"])
                    self.assertEqual(
                        receipt["worker_isolation"]["profile"],
                        "linux_subprocess_landlock_seccomp_v1",
                    )
                    self.assertTrue(execution.graph_persisted, execution.graph_error)
                    self.assertEqual(memory.verify_event_chain(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
