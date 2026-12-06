from __future__ import annotations

import unittest

from engine.pbe import Example, Expr, SynthesisConfig, evaluate, render, synthesize, verify_program
from engine.pbe_verifier import reference_evaluate


class PBEScientificOperatorsTests(unittest.TestCase):
    def test_independent_interpreter_agrees_on_new_numeric_and_statistical_operators(self):
        record = {"sample": [1.0, 2.0, 3.0, 4.0]}
        expressions = (
            Expr("div", (Expr("const", value=9), Expr("const", value=2))),
            Expr("mean", (Expr("field", value=("sample",)),)),
            Expr("median", (Expr("field", value=("sample",)),)),
            Expr("variance", (Expr("field", value=("sample",)),)),
            Expr("stdev", (Expr("field", value=("sample",)),)),
            Expr("quantile", (
                Expr("field", value=("sample",)), Expr("const", value=0.25)
            )),
        )
        expected = (4.5, 2.5, 2.5, 1.6666666666666667, 1.2909944487358056, 1.75)
        for expression, target in zip(expressions, expected):
            with self.subTest(expression=render(expression)):
                primary = evaluate(expression, record)
                independent = reference_evaluate(expression, record)
                self.assertAlmostEqual(primary, target)
                self.assertAlmostEqual(independent, target)
                self.assertEqual(verify_program(expression, (Example(record, target),)), ())

    def test_division_by_zero_and_invalid_quantiles_fail_closed(self):
        with self.assertRaises(TypeError):
            evaluate(Expr("div", (Expr("const", value=1), Expr("const", value=0))), {})
        with self.assertRaises(TypeError):
            evaluate(Expr("quantile", (
                Expr("const", value=[1, 2, 3]), Expr("const", value=1.5)
            )), {})

    def test_sample_variance_requires_at_least_two_observations(self):
        with self.assertRaises(TypeError):
            evaluate(Expr("variance", (Expr("const", value=[7]),)), {})

    def test_synthesizer_can_discover_a_mean_transform_from_examples(self):
        training = (
            Example({"values": [1, 3]}, 2.0),
            Example({"values": [2, 6]}, 4.0),
            Example({"values": [10, 14]}, 12.0),
        )
        validation = (Example({"values": [4, 8]}, 6.0),)
        result = synthesize(
            training, validation,
            SynthesisConfig(max_cost=2, max_candidates=10_000),
        )
        self.assertIsNotNone(result.program, result.reason)
        self.assertEqual(render(result.program), "mean(values)")
        self.assertTrue(result.held_out_passed)
        self.assertFalse(result.verified)
        self.assertEqual(verify_program(result.program, training + validation), ())

    def test_quantile_and_statistical_operators_are_in_synthesis_grammar(self):
        training = (
            Example({"values": [0, 10]}, 5.0),
            Example({"values": [2, 8]}, 5.0),
        )
        validation = (Example({"values": [4, 6]}, 5.0),)
        result = synthesize(
            training, validation,
            SynthesisConfig(max_cost=2, max_candidates=20_000),
        )
        self.assertIsNotNone(result.program, result.reason)
        self.assertTrue(verify_program(result.program, training + validation) == ())


if __name__ == "__main__":
    unittest.main()
