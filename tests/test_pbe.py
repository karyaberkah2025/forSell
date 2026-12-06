from __future__ import annotations

import unittest

from engine.pbe import (
    Example, Expr, SynthesisConfig, evaluate, render, synthesize, verify_program,
)


class ProgramByExampleTests(unittest.TestCase):
    def test_synthesizes_numeric_rule_and_checks_unseen_inputs(self):
        train = (
            Example({"quantity": 1}, 2),
            Example({"quantity": 2}, 4),
            Example({"quantity": 3}, 6),
        )
        held_out = (
            Example({"quantity": 7}, 14),
            Example({"quantity": 11}, 22),
        )
        result = synthesize(train, held_out, SynthesisConfig(max_cost=4))
        self.assertTrue(result.verified, result.reason)
        self.assertIsNotNone(result.program)
        self.assertEqual(evaluate(result.program, {"quantity": 13}), 26)
        self.assertIn(render(result.program).split("(")[0], {"add", "mul"})
        self.assertEqual(verify_program(result.program, held_out), ())

    def test_rejects_training_fit_that_fails_held_out_counterexample(self):
        train = (
            Example({"x": 1}, 2),
            Example({"x": 2}, 4),
        )
        adversarial_held_out = (Example({"x": 3}, 99),)
        result = synthesize(train, adversarial_held_out, SynthesisConfig(max_cost=3))
        self.assertFalse(result.verified)
        self.assertIsNone(result.program)
        self.assertEqual(result.counterexamples, (0,))

    def test_list_aggregation_is_synthesized_and_generalizes(self):
        train = (
            Example({"measurements": [1, 2]}, 3),
            Example({"measurements": [2, 3, 4]}, 9),
            Example({"measurements": [10]}, 10),
        )
        held_out = (Example({"measurements": [5, 8, 13]}, 26),)
        result = synthesize(train, held_out, SynthesisConfig(max_cost=3))
        self.assertTrue(result.verified, result.reason)
        self.assertEqual(evaluate(result.program, {"measurements": [4, 6]}), 10)

    def test_without_held_out_data_never_claims_verification(self):
        result = synthesize(
            (Example({"x": 2}, 4), Example({"x": 3}, 6)),
            (),
            SynthesisConfig(max_cost=3),
        )
        self.assertIsNotNone(result.program)
        self.assertFalse(result.verified)
        self.assertIn("held-out", result.reason)

    def test_interpreter_does_not_execute_input_strings(self):
        expression = Expr("field", value=("payload",))
        payload = "__import__('os').system('touch /tmp/pbe-should-not-exist')"
        self.assertEqual(evaluate(expression, {"payload": payload}), payload)

    def test_nested_field_and_independent_verifier(self):
        program = Expr("add", (
            Expr("field", value=("record", "left")),
            Expr("field", value=("record", "right")),
        ))
        examples = (
            Example({"record": {"left": 4, "right": 8}}, 12),
            Example({"record": {"left": -2, "right": 9}}, 7),
        )
        self.assertEqual(verify_program(program, examples), ())
        self.assertEqual(evaluate(program, examples[0].input), 12)


if __name__ == "__main__":
    unittest.main()
