from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

from engine.lean_process_supervisor import MAX_CAPTURE_BYTES, run_bounded_process


@unittest.skipUnless(os.name == "posix", "POSIX process groups and RLIMIT_FSIZE required")
class LeanProcessSupervisorTests(unittest.TestCase):
    def test_output_capture_is_hard_bounded(self):
        result = run_bounded_process(
            [sys.executable, "-c", "import os; os.write(1, b'x' * (2 * 1024 * 1024))"],
            cwd=None,
            env=dict(os.environ),
            timeout_seconds=5,
        )
        self.assertTrue(result.output_truncated)
        self.assertEqual(len(result.stdout.encode("utf-8")), MAX_CAPTURE_BYTES)
        self.assertNotEqual(result.returncode, 0)

    def test_timeout_kills_descendant_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "descendant-survived"
            script = (
                "import os,time; "
                "pid=os.fork(); "
                f"(time.sleep(1.5), open({str(marker)!r}, 'w').write('alive')) "
                "if pid == 0 else time.sleep(5)"
            )
            result = run_bounded_process(
                [sys.executable, "-c", script],
                cwd=directory,
                env=dict(os.environ),
                timeout_seconds=1,
            )
            self.assertTrue(result.timed_out)
            import time
            time.sleep(0.8)
            self.assertFalse(marker.exists(), "descendant survived process-group termination")


if __name__ == "__main__":
    unittest.main()
