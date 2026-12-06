from __future__ import annotations

import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore
from engine.lane_p import LanePExecutor, LanePUnavailable


class FakeStrictBackend:
    require_external_tcb = True

    def __init__(self):
        self.calls = []

    def execute_artifacts(self, source_artifact_id, input_artifact_id):
        self.calls.append((source_artifact_id, input_artifact_id))
        return {"execution_status": "FAKE_TEST_ONLY"}


class LanePIntegrationTests(unittest.TestCase):
    def test_lane_l_persists_immutable_source_and_input_before_lane_p(self):
        with tempfile.TemporaryDirectory() as directory:
            with ContentAddressedArtifactStore(directory) as store:
                backend = FakeStrictBackend()
                executor = LanePExecutor(store, backend)
                job = executor.execute(
                    "def main(data):\n    print(data['value'])\n",
                    '{"value":42}',
                )

                source = store.get("worker-source", job.source_artifact_id)
                input_bytes = store.get_bytes("worker-input", job.input_artifact_id)

                self.assertEqual(
                    source,
                    {"source": "def main(data):\n    print(data['value'])\n"},
                )
                self.assertEqual(input_bytes, b'{"value":42}')
                self.assertEqual(
                    backend.calls,
                    [(job.source_artifact_id, job.input_artifact_id)],
                )
                self.assertEqual(job.result["execution_status"], "FAKE_TEST_ONLY")

    def test_generic_host_fallback_is_rejected(self):
        class UnsafeBackend:
            require_external_tcb = False

        with tempfile.TemporaryDirectory() as directory:
            with ContentAddressedArtifactStore(directory) as store:
                with self.assertRaises(LanePUnavailable):
                    LanePExecutor(store, UnsafeBackend())

    def test_source_size_is_checked_before_artifact_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            with ContentAddressedArtifactStore(directory) as store:
                backend = FakeStrictBackend()
                executor = LanePExecutor(store, backend)
                with self.assertRaises(ValueError, match="1 MiB"):
                    executor.execute("x" * (1024 * 1024 + 1), '{"value":1}')
                self.assertEqual(backend.calls, [])


if __name__ == "__main__":
    unittest.main()
