from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from engine.cli import main
from engine.graph_memory import GraphMemory


class ResearchCliTests(unittest.TestCase):
    def test_demo_job_runs_through_cli_and_publishes_bundle(self):
        root = Path(__file__).resolve().parents[1]
        job = root / "examples" / "demo_job.json"
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "artifacts"
            output = Path(directory) / "execution.json"
            graph_db = Path(directory) / "graph.sqlite3"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main([str(job), "--store", str(store), "--output", str(output), "--graph-db", str(graph_db)])
            self.assertEqual(code, 0)
            execution = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(execution["verification"]["verdict"], "PASS")
            self.assertEqual(execution["events"][-1]["stage"], "published")
            self.assertTrue(execution["bundle_artifact_id"])
            self.assertTrue(stdout.getvalue())
            with GraphMemory(graph_db) as memory:
                self.assertTrue(memory.search_nodes("follow-up measurement", node_type="claim"))
                self.assertEqual(memory.verify_event_chain(), ())


if __name__ == "__main__":
    unittest.main()
