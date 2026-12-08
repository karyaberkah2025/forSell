from __future__ import annotations

import unittest
from unittest.mock import patch

from engine.pbe import Example, Expr, evaluate, verify_program
from engine.pbe_verifier import reference_evaluate


def field(name):
    return Expr("field", value=(name,))


def const(value):
    return Expr("const", value=value)


class PBEIndependentVerifierTests(unittest.TestCase):
    def test_verifier_bounds_generator_consumption(self):
        from engine.pbe import MAX_EXAMPLES_PER_SPLIT

        consumed = []

        def unbounded():
            index = 0
            while True:
                consumed.append(index)
                yield Example({"x": index}, index)
                index += 1

        with self.assertRaisesRegex(ValueError, "at most 2000 examples"):
            verify_program(Expr("const", value=0), unbounded())
        self.assertEqual(len(consumed), MAX_EXAMPLES_PER_SPLIT + 1)

    def test_verifier_enforces_example_byte_budget(self):
        oversized = Example({"payload": "x" * (256 * 1024)}, "ok")
        with self.assertRaisesRegex(ValueError, "256 KiB size budget"):
            verify_program(Expr("const", value="ok"), (oversized,))

    def test_verifier_enforces_aggregate_byte_budget(self):
        from engine.pbe import MAX_EXAMPLE_BYTES

        examples = tuple(
            Example({"payload": "x" * (MAX_EXAMPLE_BYTES // 2)}, index)
            for index in range(65)
        )
        with self.assertRaisesRegex(ValueError, "8 MiB aggregate size budget"):
            verify_program(Expr("const", value=0), examples)

    def test_reference_interpreter_matches_search_interpreter_for_dsl_operators(self):
        expressions = (
            Expr("add", (field("n"), const(2))),
            Expr("sub", (field("n"), const(2))),
            Expr("mul", (field("n"), const(2))),
            Expr("floordiv", (field("n"), const(2))),
            Expr("mod", (field("n"), const(2))),
            Expr("eq", (field("n"), const(2))),
            Expr("lt", (field("n"), const(3))),
            Expr("gt", (field("n"), const(1))),
            Expr("and", (field("flag"), const(True))),
            Expr("or", (field("flag"), const(False))),
            Expr("not", (field("flag"),)),
            Expr("if", (field("flag"), field("text"), const("fallback"))),
            Expr("concat", (field("text"), const("!"))),
            Expr("contains", (field("text"), const("bc"))),
            Expr("starts_with", (field("text"), const("a"))),
            Expr("len", (field("items"),)),
            Expr("sum", (field("items"),)),
            Expr("min", (field("items"),)),
            Expr("max", (field("items"),)),
            Expr("sorted", (field("items"),)),
            Expr("reverse", (field("items"),)),
            Expr("unique", (field("items"),)),
            Expr("lower", (field("text"),)),
            Expr("upper", (field("text"),)),
            Expr("strip", (field("padded"),)),
            Expr("abs", (field("negative"),)),
            Expr("neg", (field("n"),)),
        )
        record = {
            "n": 8, "flag": True, "text": "abc", "items": [3, 1, 3, 2],
            "padded": "  text  ", "negative": -5,
        }
        for expression in expressions:
            with self.subTest(op=expression.op):
                self.assertEqual(
                    reference_evaluate(expression, record),
                    evaluate(expression, record),
                )

    def test_verifier_does_not_call_candidate_search_interpreter(self):
        program = Expr("mul", (field("x"), const(3)))
        examples = (Example({"x": 7}, 21), Example({"x": 9}, 27))
        with patch("engine.pbe.evaluate", side_effect=AssertionError("search interpreter called")):
            self.assertEqual(verify_program(program, examples), ())

    def test_reference_verifier_rejects_malformed_ast_and_bad_arithmetic(self):
        malformed = Expr("add", (const(1),))
        division_by_zero = Expr("floordiv", (const(1), const(0)))
        examples = (Example({}, 1),)
        self.assertEqual(verify_program(malformed, examples), (0,))
        self.assertEqual(verify_program(division_by_zero, examples), (0,))

    def test_reference_scaled_mean_median_and_quantile_handle_extreme_values(self):
        self.assertEqual(
            reference_evaluate(Expr("mean", (field("values"),)),
                               {"values": [1.7e308, 1.7e308]}),
            1.7e308,
        )
        self.assertEqual(
            reference_evaluate(Expr("median", (field("values"),)),
                               {"values": [1.7e308, 1.7e308]}),
            1.7e308,
        )
        self.assertEqual(
            reference_evaluate(
                Expr("quantile", (field("values"), const(0.5))),
                {"values": [-1.7e308, 1.7e308]},
            ),
            0.0,
        )

    def test_reference_conditional_is_lazy(self):
        program = Expr("if", (
            Expr("gt", (field("x"), const(0))),
            const("valid"),
            Expr("floordiv", (const(1), const(0))),
        ))
        self.assertEqual(reference_evaluate(program, {"x": 1}), "valid")


if __name__ == "__main__":
    unittest.main()
