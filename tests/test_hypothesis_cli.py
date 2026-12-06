from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.hypothesis_cli import load_request
from engine.hypothesis_engine import HypothesisResearchRequest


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
