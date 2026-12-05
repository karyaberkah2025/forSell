from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from engine.cli import main


class ResearchCliTests(unittest.TestCase):
    def test_demo_job_runs_through_cli_and_publishes_bundle(self):
        root = Path(__file__).resolve().parents[1]
        job = root / "examples" / "demo_job.json"
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "artifacts"
            output = Path(directory) / "execution.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main([str(job), "--store", str(store), "--output", str(output)])
            self.assertEqual(code, 0)
            execution = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(execution["verification"]["verdict"], "PASS")
            self.assertEqual(execution["events"][-1]["stage"], "published")
            self.assertTrue(execution["bundle_artifact_id"])
            self.assertTrue(stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
