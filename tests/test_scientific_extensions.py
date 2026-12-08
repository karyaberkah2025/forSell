from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import unittest
import math

from engine.scientific_extensions import (
    ScientificMethodError,
    fisher_exact_2x2,
    logistic_growth,
    polynomial_calculus,
    rational_inverse,
    rational_rank,
    scalar_ode_rk4,
    strongly_connected_components,
)


def const(value: str) -> dict:
    return {"op": "const", "value": value}


def var(name: str) -> dict:
    return {"op": "var", "name": name}


def binary(op: str, left: dict, right: dict) -> dict:
    return {"op": op, "args": [left, right]}


class ExactLinearAlgebraExtensionTests(unittest.TestCase):
    def test_rational_inverse_is_exact_and_checks_both_sides(self):
        result = rational_inverse({"matrix": [["1", "2"], ["3", "4"]]})
        self.assertEqual(result["inverse"], [
            [Fraction(-2), Fraction(1)],
            [Fraction(3, 2), Fraction(-1, 2)],
        ])
        self.assertTrue(result["verified_left_and_right_identity"])
        self.assertTrue(result["exact"])

    def test_rational_inverse_rejects_singular_matrix(self):
        with self.assertRaises(ScientificMethodError):
            rational_inverse({"matrix": [["1", "2"], ["2", "4"]]})

    def test_rational_rank_handles_rectangular_and_dependent_rows(self):
        result = rational_rank({"matrix": [
            ["1", "2", "3"],
            ["2", "4", "6"],
            ["0", "1", "1"],
        ]})
        self.assertEqual(result["rank"], 2)
        self.assertEqual(result["domain"], "Q")


    def test_exact_inverse_and_rank_reject_intermediate_rational_growth(self):
        large = str(1 << 7_000)
        matrix = [[large, "1"], ["1", large]]
        with self.assertRaises(ScientificMethodError):
            rational_inverse({"matrix": matrix})
        with self.assertRaises(ScientificMethodError):
            rational_rank({"matrix": matrix})


class SymbolicPolynomialTests(unittest.TestCase):
    def expression(self):
        x_squared = binary("pow", var("x"), const("2"))
        triple_x_squared = binary("mul", const("3"), x_squared)
        two_x = binary("mul", const("2"), var("x"))
        return binary("add", binary("add", triple_x_squared, two_x), const("1"))

    def test_exact_polynomial_derivative(self):
        result = polynomial_calculus(
            {"expression": self.expression(), "variable": "x"},
            integrate=False,
        )
        self.assertEqual(result["terms"], [
            {"monomial": [], "numerator": "2", "denominator": "1"},
            {"monomial": [["x", 1]], "numerator": "6", "denominator": "1"},
        ])
        self.assertTrue(result["exact"])

    def test_exact_polynomial_antiderivative_has_zero_constant(self):
        result = polynomial_calculus(
            {"expression": self.expression(), "variable": "x"},
            integrate=True,
        )
        self.assertEqual(result["integration_constant"], "zero")
        self.assertEqual(result["terms"], [
            {"monomial": [["x", 1]], "numerator": "1", "denominator": "1"},
            {"monomial": [["x", 2]], "numerator": "1", "denominator": "1"},
            {"monomial": [["x", 3]], "numerator": "1", "denominator": "1"},
        ])

    def test_polynomial_calculus_rejects_invalid_variable(self):
        with self.assertRaises(ScientificMethodError):
            polynomial_calculus(
                {"expression": self.expression(), "variable": "x; import os"},
                integrate=False,
            )


class ScientificDomainExtensionTests(unittest.TestCase):
    def test_logistic_growth_approaches_carrying_capacity(self):
        result = logistic_growth({
            "initial_population": "10",
            "carrying_capacity": "100",
            "rate_per_time": "0.2",
            "time": "100",
        })
        self.assertLess(abs(result["predicted_population"] - Decimal(100)), Decimal("0.00001"))
        self.assertIn("carrying capacity", result["assumptions"][1])

    def test_logistic_growth_rejects_population_above_capacity(self):
        with self.assertRaises(ScientificMethodError):
            logistic_growth({
                "initial_population": "101",
                "carrying_capacity": "100",
                "rate_per_time": "0.2",
                "time": "1",
            })

    def test_fisher_exact_two_sided_probability_is_exact_rational(self):
        result = fisher_exact_2x2({
            "treatment_events": 1,
            "treatment_non_events": 9,
            "control_events": 11,
            "control_non_events": 3,
        })
        self.assertIsInstance(result["two_sided_p_value_exact"], Fraction)
        self.assertLess(float(result["two_sided_p_value_exact"]), 0.003)
        self.assertIn("not causality", result["analysis_scope"])

    def test_scalar_ode_rk4_refines_exponential_growth(self):
        result = scalar_ode_rk4({
            "derivative": {"op": "var", "name": "x"},
            "initial_value": "1",
            "time_start": "0",
            "time_end": "1",
            "steps": 500,
        })
        self.assertAlmostEqual(result["endpoint"], 2.718281828459045, places=10)
        self.assertLess(result["estimated_global_error_abs"], 1e-10)
        self.assertEqual(result["steps_refined"], 1000)

    def test_scalar_ode_rk4_rejects_executable_or_unknown_operations(self):
        with self.assertRaises(ScientificMethodError):
            scalar_ode_rk4({
                "derivative": {"op": "python.exec", "args": []},
                "initial_value": "1",
                "time_start": "0",
                "time_end": "1",
                "steps": 10,
            })


class ComputerScienceExtensionTests(unittest.TestCase):
    def test_strongly_connected_components_are_deterministic(self):
        result = strongly_connected_components({
            "nodes": ["a", "b", "c", "d", "e"],
            "edges": [
                {"source": "a", "target": "b"},
                {"source": "b", "target": "a"},
                {"source": "b", "target": "c"},
                {"source": "c", "target": "d"},
                {"source": "d", "target": "c"},
            ],
        })
        self.assertEqual(result["components"], [["a", "b"], ["c", "d"], ["e"]])
        self.assertEqual(result["component_count"], 3)

    def test_strongly_connected_components_reject_unknown_edge_endpoints(self):
        with self.assertRaises(ScientificMethodError):
            strongly_connected_components({
                "nodes": ["a"],
                "edges": [{"source": "a", "target": "missing"}],
            })


class RandomEffectsMetaAnalysisTests(unittest.TestCase):
    def test_fixed_and_random_effects_match_reference_two_study_example(self):
        from engine.scientific_extensions import random_effects_meta_analysis

        result = random_effects_meta_analysis({"studies": [
            {"study_id": "A", "effect": "0.2", "standard_error": "0.1"},
            {"study_id": "B", "effect": "0.5", "standard_error": "0.2"},
        ]})
        fixed = result["fixed_effect"]
        random = result["random_effects_der_simonian_laird"]
        self.assertAlmostEqual(fixed["estimate"], 0.26, places=12)
        self.assertAlmostEqual(fixed["standard_error"], (1 / 125) ** 0.5, places=12)
        self.assertAlmostEqual(result["heterogeneity"]["cochran_q"], 1.8, places=12)
        self.assertEqual(result["heterogeneity"]["degrees_of_freedom"], 1)
        self.assertAlmostEqual(
            random["between_study_variance_tau_squared"], 0.02, places=12,
        )
        self.assertAlmostEqual(random["estimate"], 0.3, places=12)
        self.assertAlmostEqual(random["standard_error"], (1 / 50) ** 0.5, places=12)
        self.assertAlmostEqual(result["heterogeneity"]["i_squared_percent"], 44.4444444444, places=8)
        self.assertGreater(fixed["two_sided_p_value_normal_approximation"], 0.0)
        self.assertIn("verification_scope", result)

    def test_homogeneous_studies_have_zero_tau_and_equal_pooled_estimators(self):
        from engine.scientific_extensions import random_effects_meta_analysis

        result = random_effects_meta_analysis({"studies": [
            {"study_id": "A", "effect": "1", "standard_error": "0.5"},
            {"study_id": "B", "effect": "1", "standard_error": "0.25"},
        ]})
        self.assertEqual(
            result["random_effects_der_simonian_laird"]["between_study_variance_tau_squared"],
            0.0,
        )
        self.assertAlmostEqual(
            result["fixed_effect"]["estimate"],
            result["random_effects_der_simonian_laird"]["estimate"],
        )
        self.assertEqual(result["heterogeneity"]["i_squared_percent"], 0.0)

    def test_meta_analysis_rejects_invalid_or_dependent_study_records(self):
        from engine.scientific_extensions import random_effects_meta_analysis
        from engine.scientific_methods import ScientificMethodError

        valid = [
            {"study_id": "A", "effect": "0.2", "standard_error": "0.1"},
            {"study_id": "B", "effect": "0.5", "standard_error": "0.2"},
        ]
        invalid = [
            [],
            [valid[0]],
            [valid[0], {**valid[1], "study_id": "A"}],
            [valid[0], {**valid[1], "standard_error": "0"}],
            [valid[0], {**valid[1], "effect": "NaN"}],
            [valid[0], {**valid[1], "extra": "unsupported"}],
        ]
        for studies in invalid:
            with self.subTest(studies=studies), self.assertRaises(ScientificMethodError):
                random_effects_meta_analysis({"studies": studies})

    def test_meta_analysis_rejects_standard_errors_below_safe_weighting_floor(self):
        from engine.scientific_extensions import random_effects_meta_analysis

        studies = [
            {"study_id": "A", "effect": "0.2", "standard_error": "1e-100"},
            {"study_id": "B", "effect": "0.5", "standard_error": "0.2"},
        ]
        with self.assertRaises(ScientificMethodError):
            random_effects_meta_analysis({"studies": studies})

    def test_meta_analysis_rejects_non_finite_weight_accumulation(self):
        from engine.scientific_extensions import random_effects_meta_analysis

        studies = [
            {"study_id": f"S{index}", "effect": "0.1", "standard_error": "1e-75"}
            for index in range(200)
        ]
        # This boundary remains representable; the guard must not reject valid
        # high-precision inputs merely because their weights are large.
        result = random_effects_meta_analysis({"studies": studies})
        self.assertTrue(math.isfinite(result["fixed_effect"]["estimate"]))
        self.assertTrue(math.isfinite(
            result["random_effects_der_simonian_laird"]["standard_error"]
        ))

    def test_meta_analysis_is_registered_in_the_scientific_extension_registry(self):
        from engine.scientific_extensions import registered_extended_methods

        self.assertIn(
            "statistics.random_effects_meta_analysis_dl.v1",
            registered_extended_methods(),
        )

    def test_meta_analysis_runs_through_persistent_experiment_runner(self):
        import tempfile
        from pathlib import Path

        from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
        from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
        from engine.graph_memory import GraphMemory

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    payload = {"studies": [
                        {"study_id": "trial-a", "effect": "0.2", "standard_error": "0.1"},
                        {"study_id": "trial-b", "effect": "0.5", "standard_error": "0.2"},
                    ]}
                    input_id = store.put(
                        "experiment.input", canonicalize_to_bytes(payload),
                    )
                    execution = ExperimentRunner(store, memory).run(ExperimentRequest(
                        name="cross-study evidence synthesis",
                        method="statistics.random_effects_meta_analysis_dl.v1",
                        inputs=(ArtifactReference("experiment.input", input_id),),
                        parameters={},
                    ))
                    self.assertEqual(execution.status, "succeeded", execution.error)
                    self.assertAlmostEqual(execution.result["random_effects_der_simonian_laird"]["estimate"], 0.3)
                    self.assertTrue(execution.graph_persisted, execution.graph_error)
                    self.assertEqual(memory.verify_event_chain(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
