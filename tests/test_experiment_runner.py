from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.experiment_runner import (
    ArtifactReference,
    ExperimentRequest,
    ExperimentRequestError,
    ExperimentRunner,
    decode_experiment_result,
)
from engine.graph_memory import GraphMemory


class ExperimentRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.store = ContentAddressedArtifactStore(root / "artifacts")
        self.runner = ExperimentRunner(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def request(self, method, payload, *, parameters=None, seed=None, memory=None,
                claim_ids=(), replication_of=None):
        artifact_id = self.store.put("experiment.input", canonicalize_to_bytes(payload))
        request = ExperimentRequest(
            name="test computation",
            method=method,
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters=parameters or {},
            seed=seed,
            claim_ids=claim_ids,
            replication_of=replication_of,
        )
        runner = ExperimentRunner(self.store, memory) if memory is not None else self.runner
        return runner.run(request)

    def test_descriptive_statistics_execute_and_persist_both_artifacts(self):
        execution = self.request(
            "statistics.descriptive.v1",
            {"values": [1, 2, 3, 4, 5]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["n"], 5)
        self.assertEqual(execution.result["mean"], 3.0)
        self.assertEqual(execution.result["median"], 3.0)
        self.assertEqual(execution.result["variance_sample"], 2.5)
        receipt = self.store.get("experiment.execution", execution.execution_artifact_id)
        result = decode_experiment_result(
            self.store.get("experiment.result", execution.result_artifact_id)
        )
        self.assertEqual(receipt["status"], "succeeded")
        self.assertEqual(receipt["method"], "statistics.descriptive.v1")
        self.assertEqual(result, execution.result)
        self.assertEqual(receipt["protocol_digest"], execution.protocol_digest)

    def test_decimal_inputs_round_trip_without_weakening_canonical_json(self):
        execution = self.request(
            "statistics.descriptive.v1",
            {"values": [
                {"$decimal": "0.1"},
                {"$decimal": "0.2"},
                {"$decimal": "0.3"},
            ]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertAlmostEqual(execution.result["mean"], 0.2, places=15)
        receipt = self.store.get("experiment.execution", execution.execution_artifact_id)
        self.assertIsInstance(receipt["elapsed_ms"], str)
        input_reference = receipt["input_artifacts"][0]
        raw_input = self.store.get(
            input_reference["artifact_kind"], input_reference["artifact_id"]
        )
        self.assertEqual(
            raw_input["values"],
            [{"$decimal": "0.1"}, {"$decimal": "0.2"}, {"$decimal": "0.3"}],
        )

    def test_descriptive_statistics_use_scaled_arithmetic_for_extreme_finite_values(self):
        execution = self.request(
            "statistics.descriptive.v1",
            {"values": [10**308, 10**308]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["mean"], 1e308)
        self.assertEqual(execution.result["median"], 1e308)
        self.assertEqual(execution.result["variance_population"], 0.0)

    def test_ols_normalizes_extreme_finite_inputs_before_centering(self):
        execution = self.request(
            "statistics.linear_regression_ols.v1",
            {"x": [-10**308, 10**308], "y": [-10**308, 10**308]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["slope"], 1.0)
        self.assertEqual(execution.result["intercept"], 0.0)
        self.assertEqual(execution.result["residual_sum_squares"], 0.0)
        self.assertEqual(execution.result["r_squared"], 1.0)

    def test_permutation_test_uses_scaled_means_for_large_finite_groups(self):
        execution = self.request(
            "statistics.permutation_mean_difference.v1",
            {
                "group_a": [10**308, 10**308],
                "group_b": [10**308, 10**308],
            },
            parameters={"iterations": 99},
            seed=7,
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["observed_mean_difference"], 0.0)
        self.assertEqual(execution.result["two_sided_p_value_monte_carlo"], 1.0)

    def test_ols_regression_computes_slope_intercept_and_residuals(self):
        execution = self.request(
            "statistics.linear_regression_ols.v1",
            {"x": [1, 2, 3, 4], "y": [3, 5, 7, 9]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertAlmostEqual(execution.result["slope"], 2.0)
        self.assertAlmostEqual(execution.result["intercept"], 1.0)
        self.assertAlmostEqual(execution.result["r_squared"], 1.0)
        self.assertAlmostEqual(execution.result["residual_sum_squares"], 0.0)

    def test_ols_regression_centers_predictions_before_calculating_residuals(self):
        perfect = self.request(
            "statistics.linear_regression_ols.v1",
            {"x": [1, 2, 3, 4], "y": [3, 5, 7, 9]},
        )
        self.assertEqual(perfect.status, "succeeded", perfect.error)
        self.assertAlmostEqual(perfect.result["slope"], 2.0)
        self.assertAlmostEqual(perfect.result["intercept"], 1.0)
        self.assertAlmostEqual(perfect.result["residual_sum_squares"], 0.0)
        self.assertAlmostEqual(perfect.result["r_squared"], 1.0)

        residual_fit = self.request(
            "statistics.linear_regression_ols.v1",
            {"x": [1, 2, 3, 4], "y": [2, 5, 6, 9]},
        )
        self.assertEqual(residual_fit.status, "succeeded", residual_fit.error)
        self.assertAlmostEqual(residual_fit.result["slope"], 2.2)
        self.assertAlmostEqual(residual_fit.result["intercept"], 0.0)
        self.assertAlmostEqual(residual_fit.result["residual_sum_squares"], 0.8)
        self.assertAlmostEqual(residual_fit.result["r_squared"], 0.968)
        self.assertAlmostEqual(
            residual_fit.result["pearson_correlation"] ** 2, 0.968
        )

    def test_seeded_permutation_test_is_reproducible(self):
        payload = {"group_a": [7, 8, 9, 10], "group_b": [1, 2, 3, 4]}
        first = self.request(
            "statistics.permutation_mean_difference.v1", payload,
            parameters={"iterations": 999}, seed=2026,
        )
        second = self.request(
            "statistics.permutation_mean_difference.v1", payload,
            parameters={"iterations": 999}, seed=2026,
        )
        self.assertEqual(first.status, "succeeded", first.error)
        self.assertEqual(first.result, second.result)
        self.assertEqual(first.result["seed"], 2026)
        self.assertEqual(first.result["iterations"], 999)

    def test_permutation_test_enforces_total_work_budget_before_execution(self):
        payload = {
            "group_a": list(range(1_000)),
            "group_b": list(range(1_000, 2_000)),
        }
        execution = self.request(
            "statistics.permutation_mean_difference.v1",
            payload,
            parameters={"iterations": 2_000},
            seed=7,
        )
        self.assertEqual(execution.status, "failed")
        self.assertIn("computation budget", execution.error["message"])

    def test_permutation_test_requires_explicit_seed(self):
        execution = self.request(
            "statistics.permutation_mean_difference.v1",
            {"group_a": [1, 2], "group_b": [3, 4]},
            parameters={"iterations": 99},
        )
        self.assertEqual(execution.status, "failed")
        self.assertIn("explicit", execution.error["message"])
        receipt = self.store.get("experiment.execution", execution.execution_artifact_id)
        self.assertEqual(receipt["status"], "failed")
        self.assertIsNone(receipt["result_artifact_id"])

    def test_matrix_multiplication_is_real_computation(self):
        execution = self.request(
            "math.matrix_multiply.v1",
            {"left": [[1, 2], [3, 4]], "right": [[5, 6], [7, 8]]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["matrix"], [[19.0, 22.0], [43.0, 50.0]])

    def test_scaled_pivot_linear_solver_returns_solution_and_residual(self):
        execution = self.request(
            "math.solve_linear_system.v1",
            {"matrix": [[0, 2], [1, 1]], "vector": [4, 3]},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertAlmostEqual(execution.result["solution"][0], 1.0)
        self.assertAlmostEqual(execution.result["solution"][1], 2.0)
        self.assertLess(execution.result["residual_l2_norm"], 1e-12)

    def test_singular_linear_system_is_recorded_as_failed_execution(self):
        execution = self.request(
            "math.solve_linear_system.v1",
            {"matrix": [[1, 2], [2, 4]], "vector": [3, 6]},
        )
        self.assertEqual(execution.status, "failed")
        self.assertIn("singular", execution.error["message"])
        self.assertIsNone(execution.result_artifact_id)

    def test_tcb_math_mode_hides_and_blocks_host_only_proof_methods(self):
        proof_methods = (
            "math.proof.polynomial_identity.v1",
            "math.proof.verify_certificate.v1",
            "math.proof.lean4_mathlib.v1",
        )
        with patch.dict(os.environ, {"FORESELL_REQUIRE_TCB_MATH": "1"}):
            exposed = set(self.runner.methods())
            for method in proof_methods:
                with self.subTest(method=method):
                    self.assertNotIn(method, exposed)

            proof_input = {
                "left": {"op": "const", "value": 1, "args": []},
                "right": {"op": "const", "value": 1, "args": []},
            }
            for method in proof_methods:
                with self.subTest(blocked_method=method):
                    execution = self.request(method, proof_input)
                    self.assertEqual(execution.status, "failed")
                    self.assertIn(
                        "host-side proof methods are disabled",
                        execution.error["message"],
                    )

    def test_invalid_tcb_math_policy_fails_closed(self):
        with patch.dict(os.environ, {"FORESELL_REQUIRE_TCB_MATH": "enabled"}):
            with self.assertRaisesRegex(ExperimentRequestError, "exactly 0 or 1"):
                self.runner.methods()
            execution = self.request(
                "math.proof.lean4_mathlib.v1",
                {
                    "left": {"op": "const", "value": 1, "args": []},
                    "right": {"op": "const", "value": 1, "args": []},
                },
            )
            self.assertEqual(execution.status, "failed")
            self.assertIn("exactly 0 or 1", execution.error["message"])

    def test_unknown_method_does_not_import_or_execute_user_code(self):
        payload = {"source": "__import__('os').system('touch /tmp/forSell-pwned')"}
        execution = self.request("python.exec", payload)
        self.assertEqual(execution.status, "failed")
        self.assertIn("arbitrary imports", execution.error["message"])
        self.assertIsNone(execution.result_artifact_id)

    def test_pbe_apply_runs_bounded_dsl_without_python_eval(self):
        execution = self.request(
            "pbe.apply.v1",
            {"records": [{"x": 2}, {"x": 5}]},
            parameters={"program": {
                "op": "mul",
                "value": None,
                "args": [
                    {"op": "field", "value": ["x"], "args": []},
                    {"op": "const", "value": 3, "args": []},
                ],
            }},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["outputs"], [6, 15])
        self.assertFalse("verified" in execution.result)

    def test_pbe_synthesis_enforces_candidate_example_work_budget(self):
        training = [
            {"input": {"value": index}, "output": index}
            for index in range(20)
        ]
        execution = self.request(
            "pbe.synthesize.v1",
            {"training": training, "validation": [
                {"input": {"value": 21}, "output": 21}
            ]},
            parameters={"config": {"max_cost": 1, "max_candidates": 250_000}},
        )
        self.assertEqual(execution.status, "failed")
        self.assertIn("candidate-example evaluation budget", execution.error["message"])

    def test_pbe_synthesis_requires_independent_reference_and_held_out_pass(self):
        execution = self.request(
            "pbe.synthesize.v1",
            {
                "training": [
                    {"input": {"x": 1}, "output": 2},
                    {"input": {"x": 2}, "output": 4},
                    {"input": {"x": 3}, "output": 6},
                ],
                "validation": [{"input": {"x": 9}, "output": 18}],
            },
            parameters={"config": {"max_cost": 3}},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertTrue(execution.result["verified"], execution.result)
        self.assertTrue(execution.result["held_out_passed"])
        self.assertEqual(execution.result["independent_reference_failures"], [])

    def test_bad_input_is_recorded_and_artifact_integrity_is_enforced(self):
        artifact_id = self.store.put("experiment.input", canonicalize_to_bytes({"values": [True, 1]}))
        reference = ArtifactReference("experiment.input", artifact_id)
        execution = self.runner.run(ExperimentRequest(
            name="invalid data",
            method="statistics.descriptive.v1",
            inputs=(reference,),
            parameters={},
        ))
        self.assertEqual(execution.status, "failed")
        self.assertIn("booleans", execution.error["message"])
        self.assertIsNotNone(execution.execution_artifact_id)

    def test_graph_memory_links_execution_protocol_inputs_results_and_claims(self):
        claim_id = "a" * 64
        graph = GraphMemory(Path(self.temp.name) / "memory.sqlite3")
        self.addCleanup(graph.close)
        graph.append_node(claim_id, "claim", {"statement": "A computational hypothesis"})
        execution = self.request(
            "statistics.descriptive.v1", {"values": [2, 4, 6]},
            memory=graph, claim_ids=(claim_id,),
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertTrue(execution.graph_persisted, execution.graph_error)
        receipt = self.store.get("experiment.execution", execution.execution_artifact_id)
        experiment = graph.get_node(receipt["experiment_id"])
        self.assertEqual(experiment.content["execution_status"], "succeeded")
        self.assertEqual(
            experiment.content["execution_receipt_artifact_id"],
            execution.execution_artifact_id,
        )
        self.assertEqual(graph.verify_event_chain(), ())
        self.assertEqual(graph.verify_projection(), ())

    def test_single_input_methods_reject_silently_ignored_extra_artifacts(self):
        first = self.store.put("experiment.input", canonicalize_to_bytes({"values": [1, 2, 3]}))
        second = self.store.put("experiment.input", canonicalize_to_bytes({"values": [4, 5, 6]}))
        request = ExperimentRequest(
            name="reject extra input",
            method="statistics.descriptive.v1",
            inputs=(
                ArtifactReference("experiment.input", first),
                ArtifactReference("experiment.input", second),
            ),
            parameters={},
        )
        execution = self.runner.run(request)
        self.assertEqual(execution.status, "failed")
        self.assertIn("exactly one input", execution.error["message"])

    def test_programmatic_method_registration_is_explicit_and_collision_safe(self):
        self.runner.register_method(
            "test.double.v1",
            lambda inputs, parameters, seed: {"value": inputs[0]["value"] * 2},
        )
        execution = self.request("test.double.v1", {"value": 21})
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["value"], 42)
        with self.assertRaises(ValueError):
            self.runner.register_method("test.double.v1", lambda *_: {})

    def test_cli_executes_a_real_method_and_emits_result(self):
        from engine.experiment_cli import main

        root = Path(self.temp.name)
        spec = root / "experiment.json"
        spec.write_text(json.dumps({
            "schema": "FORESELL-EXPERIMENT-SPEC-1",
            "name": "CLI descriptive run",
            "method": "statistics.descriptive.v1",
            "inputs": [{"values": [2, 4, 6, 8]}],
        }), encoding="utf-8")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main([
                str(spec), "--artifact-dir", str(root / "cli-artifacts"),
                "--graph-db", str(root / "cli-memory.sqlite3"),
            ])
        report = json.loads(stdout.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(report["status"], "succeeded")
        self.assertEqual(report["result"]["mean"], 5.0)
        self.assertTrue(report["graph_persisted"])


    def test_actual_runner_receipts_can_be_audited_as_independent_replication(self):
        claim_id = "b" * 64
        graph = GraphMemory(Path(self.temp.name) / "replication-memory.sqlite3")
        self.addCleanup(graph.close)
        graph.append_node(claim_id, "claim", {"statement": "A computational result is reproducible"})
        original = self.request(
            "statistics.descriptive.v1", {"values": [1, 2, 3]},
            memory=graph, claim_ids=(claim_id,),
        )
        self.assertEqual(original.status, "succeeded", original.error)
        original_record = self.store.get("experiment.execution", original.execution_artifact_id)
        replica = self.request(
            "statistics.descriptive.v1", {"values": [0, 2, 4]},
            memory=graph, claim_ids=(claim_id,),
            replication_of=original_record["experiment_id"],
        )
        self.assertEqual(replica.status, "succeeded", replica.error)
        replica_record = self.store.get("experiment.execution", replica.execution_artifact_id)
        self.assertEqual(original.protocol_digest, replica.protocol_digest)
        report = graph.validate_knowledge(persist=False)
        audited = next(
            item for item in report["experiments"]
            if item["experiment_id"] == replica_record["experiment_id"]
        )
        self.assertEqual(audited["status"], "replication_record_complete", audited["issues"])
        self.assertEqual(audited["environment_comparison"], "same_recorded_execution_environment")
        self.assertEqual(audited["execution_receipt_status"], "graph_receipt_link_consistent")
        self.assertEqual(audited["outcome_comparison"], "exact_numeric_match")

        # A replica cannot inherit trust from the original run when its own receipt is removed.
        replica_node = graph.get_node(replica_record["experiment_id"])
        forged_record = dict(replica_node.content)
        forged_record.pop("execution_receipt_artifact_id", None)
        graph.append_node(replica_record["experiment_id"], "experiment", forged_record)
        rechecked = graph.validate_knowledge(persist=False)
        downgraded = next(
            item for item in rechecked["experiments"]
            if item["experiment_id"] == replica_record["experiment_id"]
        )
        self.assertEqual(downgraded["execution_receipt_status"], "invalid_or_missing")
        self.assertEqual(downgraded["status"], "incomplete_replication_record")
        self.assertIn("execution_receipt_link_invalid", downgraded["issues"])


    def test_research_core_exposes_the_same_execution_engine(self):
        from engine.core import ResearchIntelligenceCore

        core = ResearchIntelligenceCore(self.store)
        artifact_id = self.store.put("experiment.input", canonicalize_to_bytes({"values": [10, 20, 30]}))
        request = ExperimentRequest(
            name="Research Core delegated compute",
            method="statistics.descriptive.v1",
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters={},
        )
        execution = core.run_experiment(request)
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["mean"], 20.0)


if __name__ == "__main__":
    unittest.main()
