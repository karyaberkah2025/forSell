from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner


class IsolatedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = ContentAddressedArtifactStore(self.root / "artifacts")
        self.runner = ExperimentRunner(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def run_method(self, method, payload, parameters=None):
        artifact_id = self.store.put(
            "experiment.input",
            canonicalize_to_bytes(payload),
        )
        return self.runner.run(ExperimentRequest(
            name="isolated worker integration",
            method=method,
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters=parameters or {},
        ))

    def assert_worker_isolated(self, execution):
        self.assertEqual(execution.status, "succeeded", execution.error)
        receipt = self.store.get(
            "experiment.execution",
            execution.execution_artifact_id,
        )
        isolation = receipt["worker_isolation"]
        self.assertEqual(
            isolation["profile"],
            "linux_subprocess_landlock_seccomp_v1",
        )
        self.assertTrue(isolation["isolated"])
        self.assertTrue(isolation["no_new_privs"])
        self.assertTrue(isolation["filesystem"]["enabled"])
        self.assertEqual(
            isolation["filesystem"]["filesystem_writes"],
            "temporary-worker-directory-only",
        )
        self.assertTrue(isolation["syscalls"]["network_syscalls_denied"])
        self.assertEqual(
            isolation["syscalls"]["profile"],
            "repository_reviewed_default_deny_worker_allowlist",
        )
        self.assertEqual(isolation["syscalls"]["default_action"], "EPERM")
        self.assertTrue(isolation["syscalls"]["executable_memory_denied"])
        self.assertNotIn("socket", isolation["syscalls"]["allowed_syscalls"])
        self.assertNotIn("connect", isolation["syscalls"]["allowed_syscalls"])
        self.assertGreaterEqual(isolation["resource_limits"]["cpu_seconds"], 1)

    def test_builtin_statistical_method_executes_inside_isolated_worker(self):
        execution = self.run_method(
            "statistics.descriptive.v1",
            {"values": [1, 2, 3, 4, 5]},
        )
        self.assert_worker_isolated(execution)
        self.assertEqual(execution.result["mean"], 3.0)
        self.assertEqual(execution.result["median"], 3.0)

    def test_builtin_pbe_synthesis_executes_and_keeps_independent_validation(self):
        execution = self.run_method(
            "pbe.synthesize.v1",
            {
                "training": [
                    {"input": {"x": 1}, "output": 2},
                    {"input": {"x": 2}, "output": 4},
                    {"input": {"x": 3}, "output": 6},
                ],
                "validation": [{"input": {"x": 9}, "output": 18}],
            },
            {"config": {"max_cost": 3}},
        )
        self.assert_worker_isolated(execution)
        self.assertTrue(execution.result["verified"])
        self.assertTrue(execution.result["held_out_passed"])
        self.assertEqual(execution.result["independent_reference_failures"], [])

    def test_exact_polynomial_method_round_trips_fraction_results_through_worker(self):
        x = {"op": "var", "name": "x"}
        two = {"op": "const", "value": "2"}
        expression = {"op": "mul", "args": [two, x]}
        execution = self.run_method(
            "math.polynomial.derivative.v1",
            {"expression": expression, "variable": "x"},
        )
        self.assert_worker_isolated(execution)
        self.assertEqual(
            execution.result["terms"],
            [{"monomial": [], "numerator": "2", "denominator": "1"}],
        )


if __name__ == "__main__":
    unittest.main()
