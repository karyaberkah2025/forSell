from __future__ import annotations

import unittest

from engine.exact_math import create_polynomial_identity_certificate
from engine.polynomial_tcb_worker import (
    ExactPolynomialError,
    create_polynomial_identity_certificate as tcb_certificate,
)


class PolynomialTcbWorkerTests(unittest.TestCase):
    @staticmethod
    def square():
        x = {"op": "var", "name": "x"}
        return {"op": "mul", "args": [x, x]}

    def test_tcb_worker_certificate_matches_host_exact_normalizer(self):
        square = self.square()
        identity = tcb_certificate(square, {
            "op": "mul",
            "args": [
                {"op": "const", "value": "1/1"},
                self.square(),
            ],
        })
        host = create_polynomial_identity_certificate(square, {
            "op": "mul",
            "args": [
                {"op": "const", "value": "1/1"},
                self.square(),
            ],
        })
        self.assertEqual(identity, host)
        self.assertTrue(identity["identity"])
        self.assertEqual(identity["status"], "proved_by_exact_normalization")

    def test_tcb_worker_finds_nonidentity_without_sampling(self):
        square = self.square()
        linear = {"op": "var", "name": "x"}
        result = tcb_certificate(square, linear)
        self.assertFalse(result["identity"])
        self.assertEqual(result["status"], "not_proved")

    def test_tcb_worker_rejects_unsupported_grammar_and_bounded_input_overflow(self):
        with self.assertRaisesRegex(ExactPolynomialError, "unsupported operation"):
            tcb_certificate(
                {"op": "div", "args": [
                    {"op": "var", "name": "x"},
                    {"op": "const", "value": 2},
                ]},
                {"op": "var", "name": "x"},
            )
        with self.assertRaisesRegex(ExactPolynomialError, "bit budget"):
            tcb_certificate(
                {"op": "const", "value": str(1 << 13_001)},
                {"op": "const", "value": 0},
            )


if __name__ == "__main__":
    unittest.main()
