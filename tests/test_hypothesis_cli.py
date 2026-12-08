from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.hypothesis_cli import load_request, load_request_bytes
from engine.hypothesis_engine import HypothesisResearchRequest
from engine.polynomial_research import PolynomialConjectureRequest


class HypothesisCliRequestTests(unittest.TestCase):
    def test_loads_valid_versioned_request(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.json"
            path.write_text(json.dumps({
                "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
                "question": "Does the mean of [1,2,3] equal 2?",
                "scope": "Only the supplied vector.",
                "author": "test",
                "created_at": "2026-12-06T00:00:00Z",
                "max_iterations": 4,
            }), encoding="utf-8")
            request, iterations = load_request(path)
        self.assertIsInstance(request, HypothesisResearchRequest)
        self.assertEqual(request.question, "Does the mean of [1,2,3] equal 2?")
        self.assertEqual(iterations, 4)

    def test_loads_bounded_request_from_api_stream_bytes(self):
        payload = json.dumps({
            "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
            "question": "Can the registered method reproduce the supplied result?",
            "scope": "Only the supplied deterministic data.",
            "max_iterations": 2,
        }).encode("utf-8")
        request, iterations = load_request_bytes(payload)
        self.assertEqual(request.question, "Can the registered method reproduce the supplied result?")
        self.assertEqual(iterations, 2)

    def test_loads_optional_bounded_polynomial_conjecture_request(self):
        polynomial = {
            "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
            "name": "square function",
            "training_examples": [{"input": {"x": 1}, "output": 1}],
            "validation_examples": [{"input": {"x": 0}, "output": 0}],
            "specification": {
                "op": "mul",
                "args": [
                    {"op": "field", "value": ["x"]},
                    {"op": "field", "value": ["x"]},
                ],
            },
            "max_iterations": 4,
            "max_counterexample_evaluations": 25,
        }
        payload = json.dumps({
            "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
            "question": "Investigate the supplied square-function hypothesis",
            "scope": "Use the explicit polynomial specification and exact integer observations",
            "polynomial_conjecture": polynomial,
        }).encode("utf-8")
        request, iterations = load_request_bytes(payload)
        self.assertEqual(iterations, 3)
        self.assertIsInstance(request.polynomial_conjecture, PolynomialConjectureRequest)
        self.assertEqual(request.polynomial_conjecture.name, "square function")
        self.assertEqual(request.polynomial_conjecture.max_iterations, 4)

    def test_stream_request_size_limit_is_enforced(self):
        with self.assertRaises(ValueError):
            load_request_bytes(b"x" * (64 * 1024 + 1))

    def test_rejects_unsupported_fields_and_wrong_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.json"
            path.write_text(json.dumps({
                "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
                "question": "q",
                "scope": "s",
                "api_key": "must never be accepted",
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_request(path)
            path.write_text(json.dumps({
                "schema": "FORESELL-EXPERIMENT-SPEC-1",
                "question": "q",
                "scope": "s",
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_request(path)

    def test_request_size_and_iteration_limits_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.json"
            path.write_text(json.dumps({
                "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
                "question": "q",
                "scope": "s",
                "max_iterations": 9,
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_request(path)
            path.write_text(
                '{"schema":"FORESELL-HYPOTHESIS-REQUEST-1","question":"'
                + ("x" * 70_000)
                + '","scope":"s"}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_request(path)


if __name__ == "__main__":
    unittest.main()
