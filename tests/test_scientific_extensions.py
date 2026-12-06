from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import unittest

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


if __name__ == "__main__":
    unittest.main()
