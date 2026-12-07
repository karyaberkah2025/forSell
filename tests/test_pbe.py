from __future__ import annotations

import unittest

from engine.pbe import (
    Example, Expr, SynthesisConfig, SynthesisError, evaluate, render, synthesize, verify_program,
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
        self.assertTrue(result.held_out_passed, result.reason)
        self.assertFalse(result.verified, "search interpreter must not claim independent verification")
        self.assertIsNotNone(result.program)
        self.assertEqual(evaluate(result.program, {"quantity": 13}), 26)
        self.assertIn(render(result.program).split("(")[0], {"add", "mul"})
        self.assertEqual(verify_program(result.program, held_out), ())

    def test_derives_numeric_constants_from_training_input_output_relations(self):
        training = (
            Example({"quantity": 2}, 14),
            Example({"quantity": 3}, 21),
            Example({"quantity": 5}, 35),
        )
        held_out = (Example({"quantity": 7}, 49),)
        result = synthesize(training, held_out, SynthesisConfig(max_cost=3))
        self.assertTrue(result.held_out_passed, result.reason)
        self.assertFalse(result.verified, "search interpreter must not claim independent verification")
        self.assertEqual(evaluate(result.program, {"quantity": 11}), 77)
        self.assertIn("7", render(result.program))

    def test_rejects_training_fit_that_fails_held_out_counterexample(self):
        train = (
            Example({"x": 1}, 2),
            Example({"x": 2}, 4),
        )
        adversarial_held_out = (Example({"x": 3}, 99),)
        result = synthesize(train, adversarial_held_out, SynthesisConfig(max_cost=3))
        self.assertFalse(result.held_out_passed)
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
        self.assertTrue(result.held_out_passed, result.reason)
        self.assertFalse(result.verified, "search interpreter must not claim independent verification")
        self.assertEqual(evaluate(result.program, {"measurements": [4, 6]}), 10)

    def test_without_held_out_data_never_claims_verification(self):
        result = synthesize(
            (Example({"x": 2}, 4), Example({"x": 3}, 6)),
            (),
            SynthesisConfig(max_cost=3),
        )
        self.assertIsNotNone(result.program)
        self.assertFalse(result.held_out_passed)
        self.assertIn("held-out", result.reason)

    def test_lowest_cost_candidate_is_checked_before_budget_exhaustion(self):
        result = synthesize(
            (Example({"x": 5}, 5),),
            (Example({"x": 7}, 7),),
            SynthesisConfig(max_cost=4, max_candidates=1),
        )
        self.assertTrue(result.held_out_passed, result.reason)
        self.assertFalse(result.verified, "search interpreter must not claim independent verification")
        self.assertEqual(result.explored_candidates, 1)

    def test_candidate_budget_counts_invalid_generated_terms(self):
        result = synthesize(
            (Example({"x": 2}, 100),),
            (Example({"x": 3}, 100),),
            SynthesisConfig(max_cost=5, max_candidates=1),
        )
        self.assertEqual(result.explored_candidates, 1)
        self.assertIn("budget exhausted", result.reason)

    def test_synthesis_enforces_candidate_example_work_budget_for_all_callers(self):
        training = (Example({"x": 0}, 0),)
        validation = tuple(Example({"x": index}, index) for index in range(1, 21))
        with self.assertRaisesRegex(SynthesisError, "candidate-example evaluation budget"):
            synthesize(
                training,
                validation,
                SynthesisConfig(max_cost=1, max_candidates=250_000),
            )

    def test_synthesis_bounds_iterable_materialization_and_example_size(self):
        consumed = []

        def unbounded_examples():
            index = 0
            while True:
                consumed.append(index)
                yield Example({"x": index}, index)
                index += 1

        with self.assertRaisesRegex(SynthesisError, "at most 2000 examples"):
            synthesize(unbounded_examples(), (), SynthesisConfig(max_candidates=1))
        self.assertEqual(len(consumed), 2_001)

        oversized = Example({"text": "x" * (256 * 1024 + 1)}, "too large")
        with self.assertRaisesRegex(SynthesisError, "256 KiB size budget"):
            synthesize((oversized,), (), SynthesisConfig(max_candidates=1))

    def test_scaled_mean_median_and_quantile_handle_finite_extreme_values(self):
        self.assertEqual(
            evaluate(Expr("mean", (Expr("field", value=("values",)),)),
                     {"values": [1.7e308, 1.7e308]}),
            1.7e308,
        )
        self.assertEqual(
            evaluate(Expr("median", (Expr("field", value=("values",)),)),
                     {"values": [1.7e308, 1.7e308]}),
            1.7e308,
        )
        expression = Expr("quantile", (
            Expr("field", value=("values",)),
            Expr("const", value=0.5),
        ))
        self.assertEqual(
            evaluate(expression, {"values": [-1.7e308, 1.7e308]}),
            0.0,
        )

    def test_pbe_cli_rejects_unsupported_spec_keys(self):
        import json
        import tempfile
        from pathlib import Path
        from engine.pbe_cli import load_spec

        spec = {
            "schema": "FRONTIER-PBE-SPEC-1",
            "training": [{"input": {"x": 1}, "output": 2}],
            "validation": [],
            "config": {},
            "unexpected": True,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spec.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported top-level fields"):
                load_spec(path)

    def test_interpreter_does_not_execute_input_strings(self):
        expression = Expr("field", value=("payload",))
        payload = "__import__('os').system('touch /tmp/pbe-should-not-exist')"
        self.assertEqual(evaluate(expression, {"payload": payload}), payload)

    def test_interpreter_rejects_malformed_ast_without_index_error(self):
        malformed = (
            Expr("add", (Expr("const", value=1),)),
            Expr("not", ()),
            Expr("if", (Expr("const", value=True),)),
            Expr("field", value=()),
            Expr("unknown", ()),
        )
        for expression in malformed:
            with self.subTest(expression=expression):
                with self.assertRaises((ValueError, TypeError)):
                    evaluate(expression, {})
                with self.assertRaises((ValueError, TypeError)):
                    render(expression)

    def test_cli_requires_independent_reference_verification(self):
        import contextlib
        import io
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from engine.pbe_cli import main

        spec = {
            "schema": "FRONTIER-PBE-SPEC-1",
            "training": [
                {"input": {"x": 1}, "output": 2},
                {"input": {"x": 2}, "output": 4},
                {"input": {"x": 3}, "output": 6},
            ],
            "validation": [{"input": {"x": 9}, "output": 18}],
            "config": {"max_cost": 3},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pbe.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            stdout = io.StringIO()
            with patch("engine.pbe_cli.verify_program", return_value=(0,)):
                with contextlib.redirect_stdout(stdout):
                    code = main([str(path)])
        result = json.loads(stdout.getvalue())
        self.assertEqual(code, 2)
        self.assertFalse(result["verified"])
        self.assertEqual(result["verification_status"], "reference_verifier_rejected")
        self.assertEqual(result["independent_verification_failures"], [0])

    def test_conditional_evaluation_is_lazy(self):
        positive = Expr("if", (
            Expr("gt", (Expr("field", value=("x",)), Expr("const", value=0))),
            Expr("field", value=("value",)),
            Expr("floordiv", (Expr("const", value=1), Expr("const", value=0))),
        ))
        self.assertEqual(evaluate(positive, {"x": 1, "value": "accepted"}), "accepted")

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

    def test_json_cli_executes_synthesis_and_emits_verified_program(self):
        import contextlib
        import io
        import json
        import tempfile
        from pathlib import Path
        from engine.pbe_cli import main

        spec = {
            "schema": "FRONTIER-PBE-SPEC-1",
            "training": [
                {"input": {"x": 1}, "output": 2},
                {"input": {"x": 2}, "output": 4},
                {"input": {"x": 3}, "output": 6},
            ],
            "validation": [{"input": {"x": 9}, "output": 18}],
            "config": {"max_cost": 3},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pbe.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main([str(path)])
        self.assertEqual(code, 0)
        result = json.loads(stdout.getvalue())
        self.assertTrue(result["verified"])
        self.assertIsNotNone(result["program"])
        self.assertEqual(result["validation_examples"], 1)


if __name__ == "__main__":
    unittest.main()
