from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.hypothesis_cli import load_request, load_request_bytes, main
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

    def test_main_runs_mathematical_stage_after_persisted_hypothesis_research(self):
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
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request_path = root / "request.json"
            request_path.write_text(json.dumps({
                "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
                "question": "Research the supplied mathematical hypothesis",
                "scope": "The mathematical stage uses only the explicit rational specification",
                "polynomial_conjecture": polynomial,
            }), encoding="utf-8")
            output = io.StringIO()
            hypothesis = SimpleNamespace(
                run_id="a" * 64,
                artifact_id="b" * 64,
                to_dict=lambda: {"run_id": "a" * 64, "artifact_id": "b" * 64},
            )
            with (
                patch(
                    "engine.core.ResearchIntelligenceCore.run_hypothesis_research_from_environment",
                    return_value=hypothesis,
                ),
                patch(
                    "engine.core.ResearchIntelligenceCore.research_polynomial_conjecture",
                    return_value={"status": "THEOREM_PROVED"},
                ) as mathematical_stage,
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(main([
                    str(request_path), "--artifact-dir", str(root / "workspace"),
                    "--no-literature",
                ]), 0)
            report = json.loads(output.getvalue())
        self.assertEqual(report["mathematical_research"]["status"], "THEOREM_PROVED")
        self.assertEqual(
            mathematical_stage.call_args.kwargs["related_hypothesis_run_node_id"],
            "research-run:" + "a" * 64,
        )
        self.assertEqual(
            mathematical_stage.call_args.kwargs["related_hypothesis_artifact_id"],
            "b" * 64,
        )

    def test_main_attaches_default_obsidian_vault_to_research_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request_path = root / "request.json"
            request_path.write_text(json.dumps({
                "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
                "question": "Test automatic Obsidian integration",
                "scope": "A bounded integration test",
            }), encoding="utf-8")
            workspace = root / "workspace"
            hypothesis = SimpleNamespace(
                run_id="c" * 64,
                artifact_id="d" * 64,
                to_dict=lambda: {"run_id": "c" * 64, "artifact_id": "d" * 64},
            )
            output = io.StringIO()
            with (
                patch(
                    "engine.core.ResearchIntelligenceCore.run_hypothesis_research_from_environment",
                    return_value=hypothesis,
                ),
                patch("engine.core.ResearchIntelligenceCore.attach_obsidian_vault") as attach,
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(main([
                    str(request_path), "--artifact-dir", str(workspace),
                    "--no-literature",
                ]), 0)
            attach.assert_called_once()
            self.assertEqual(
                Path(attach.call_args.args[-1]),
                workspace / "obsidian-vault",
            )
            self.assertTrue((workspace / "obsidian-vault").is_dir())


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
