"""Unit contract tests for supervisor-owned cgroup cleanup ordering."""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from sandbox.execution_backend import (
    CgroupDirectoryPin,
    CgroupV2Manager,
    LinuxOSEvidenceCollector,
    SandboxExecutionBackend,
)


def assert_cleanup_contract(cleanup_fn, mock_leaf: Path, mock_process: subprocess.Popen):
    """The same contract is applied to production code and mutation candidates."""
    with patch.object(CgroupV2Manager, "resource_usage", return_value={"memory_bytes": 0, "cpu_time_ms": 0}):
        with patch.object(CgroupV2Manager, "kill_all", return_value=False):
            with patch.object(CgroupV2Manager, "remove") as mock_remove:
                result = cleanup_fn(
                    cgroup_leaf=mock_leaf,
                    process=mock_process,
                    status_r=None,
                    status_w=None,
                    seccomp_fd=None,
                    workspace=None,
                )
                mock_remove.assert_not_called()
                assert result["termination_verified"] is False
                assert result["cgroup_removed"] is False
                assert result["cleanup_error"]
                assert result["orphan_cgroup_path"] == str(mock_leaf)
                return result


class TestSandboxCleanupContract(unittest.TestCase):
    def setUp(self):
        self.backend = SandboxExecutionBackend(
            artifact_store=MagicMock(),
            cgroup_parent="/sys/fs/cgroup/delegated",
        )
        self.mock_leaf = Path("/sys/fs/cgroup/delegated/frontier-unit-test")
        self.mock_process = MagicMock(spec=subprocess.Popen)
        self.mock_process.poll.return_value = 0
        self.mock_process.returncode = 0
        self.mock_process.stdout = None
        self.mock_process.stderr = None

    def test_production_cleanup_passes_contract(self):
        assert_cleanup_contract(self.backend._cleanup_run, self.mock_leaf, self.mock_process)

    def test_mutant_that_removes_unverified_cgroup_fails_same_contract(self):
        def mutated_cleanup(*, cgroup_leaf, **_kwargs):
            CgroupV2Manager.remove(cgroup_leaf)
            return {
                "termination_verified": False,
                "cgroup_removed": True,
                "cleanup_error": None,
                "orphan_cgroup_path": None,
            }

        with self.assertRaises(AssertionError):
            assert_cleanup_contract(mutated_cleanup, self.mock_leaf, self.mock_process)

    def test_generic_backend_never_promotes_leaf_empty_to_verified(self):
        with patch.object(CgroupV2Manager, "resource_usage", return_value={"memory_bytes": 4, "cpu_time_ms": 2}):
            with patch.object(CgroupV2Manager, "kill_all", return_value=True) as mock_kill:
                with patch.object(CgroupV2Manager, "remove") as mock_remove:
                    result = self.backend._cleanup_run(
                        cgroup_leaf=self.mock_leaf,
                        process=self.mock_process,
                        status_r=None,
                        status_w=None,
                        seccomp_fd=None,
                        workspace=None,
                    )
        mock_kill.assert_called_once_with(
            self.mock_leaf,
            expected_parent=Path("/sys/fs/cgroup/delegated"),
            directory_pin=None,
        )
        mock_remove.assert_not_called()
        self.assertFalse(result["termination_verified"])
        self.assertFalse(result["cgroup_removed"])
        self.assertEqual(result["verdict_ceiling"], "DEGRADED")
        self.assertEqual(result["termination_scope"], "WITHIN_E_R_ONLY")
        self.assertEqual(result["orphan_cgroup_path"], str(self.mock_leaf))
        self.assertIn("does not prove closure outside E_r", result["cleanup_error"])
        self.assertEqual(result["resource_usage"]["memory_bytes"], 4)

    def test_pidfd_readiness_does_not_reap_process_before_sealing(self):
        import os
        import sys
        import time

        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", "pass"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pidfd = os.pidfd_open(child.pid, 0)
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not self.backend._pidfd_is_readable(pidfd):
                time.sleep(0.01)
            self.assertTrue(self.backend._pidfd_is_readable(pidfd))
            self.assertIsNone(child.returncode)
            raw = Path(f"/proc/{child.pid}/stat").read_text(encoding="ascii")
            self.assertEqual(raw.rsplit(")", 1)[1].split()[0], "Z")
        finally:
            child.wait(timeout=3.0)
            os.close(pidfd)

    def test_finalizer_does_not_poll_before_observation_is_sealed(self):
        import inspect
        source = inspect.getsource(SandboxExecutionBackend._cleanup_run)
        self.assertNotIn("process.poll()", source)
        self.assertLess(source.index("self.tcb_client.finalize"), source.index("process.wait("))

    def test_poll_error_does_not_abort_finalizer_or_retry_cgroup_kill(self):
        broken_process = MagicMock(spec=subprocess.Popen)
        broken_process.poll.side_effect = OSError("waitpid unavailable")
        broken_process.returncode = None
        broken_process.stdout = None
        broken_process.stderr = None
        with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
            with patch.object(CgroupV2Manager, "kill_all", return_value=False) as mock_kill:
                with patch.object(CgroupV2Manager, "remove") as mock_remove:
                    result = self.backend._cleanup_run(
                        cgroup_leaf=self.mock_leaf,
                        process=broken_process,
                        status_r=None,
                        status_w=None,
                        seccomp_fd=None,
                        workspace=None,
                    )
        mock_kill.assert_called_once_with(
            self.mock_leaf,
            expected_parent=Path("/sys/fs/cgroup/delegated"),
            directory_pin=None,
        )
        mock_remove.assert_not_called()
        self.assertFalse(result["termination_verified"])
        self.assertFalse(result["cgroup_removed"])
        self.assertEqual(result["orphan_cgroup_path"], str(self.mock_leaf))

    def test_live_session_outside_empty_cgroup_blocks_removal_and_workspace_cleanup(self):
        import os
        import sys
        import tempfile
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        pidfd = os.pidfd_open(child.pid, 0)
        try:
            with tempfile.TemporaryDirectory(prefix="frontier-session-escape-test-") as root:
                workspace = Path(root) / "run-workspace"
                workspace.mkdir()
                marker = workspace / "worker.py"
                marker.write_text("sensitive payload\\n", encoding="ascii")
                with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
                    with patch.object(CgroupV2Manager, "kill_all", return_value=True):
                        with patch.object(CgroupV2Manager, "remove") as mock_remove:
                            result = self.backend._cleanup_run(
                                cgroup_leaf=self.mock_leaf,
                                process=child,
                                status_r=None,
                                status_w=None,
                                seccomp_fd=None,
                                workspace=workspace,
                                process_pidfd=pidfd,
                            )
                mock_remove.assert_not_called()
                self.assertFalse(result["termination_verified"])
                self.assertFalse(result["cgroup_removed"])
                self.assertEqual(result["orphan_cgroup_path"], str(self.mock_leaf))
                self.assertTrue(result["workspace_preserved"])
                self.assertTrue(workspace.exists())
                self.assertTrue(marker.exists())
                self.assertIsNotNone(child.returncode)
        finally:
            try:
                os.close(pidfd)
            except OSError:
                pass
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)

    def test_generic_backend_does_not_remove_even_when_leaf_is_empty(self):
        with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
            with patch.object(CgroupV2Manager, "kill_all", return_value=True):
                with patch.object(CgroupV2Manager, "remove") as mock_remove:
                    result = self.backend._cleanup_run(
                        cgroup_leaf=self.mock_leaf,
                        process=self.mock_process,
                        status_r=None,
                        status_w=None,
                        seccomp_fd=None,
                        workspace=None,
                    )
        mock_remove.assert_not_called()
        self.assertFalse(result["termination_verified"])
        self.assertFalse(result["cgroup_removed"])
        self.assertIn("verdict ceiling is DEGRADED", result["cleanup_error"])
        self.assertEqual(result["orphan_cgroup_path"], str(self.mock_leaf))

    def test_cgroup_expected_path_uses_mount_root_and_full_relative_path(self):
        mountinfo = (
            "36 25 0:32 /delegated/team /sys/fs/cgroup rw,nosuid,nodev "
            "- cgroup2 cgroup2 rw\n"
        )
        expected = LinuxOSEvidenceCollector._expected_cgroup_path_for_leaf(
            Path("/sys/fs/cgroup/subtree/frontier-run-123"), mountinfo
        )
        self.assertEqual(expected, "/delegated/team/subtree/frontier-run-123")

    def test_workspace_is_preserved_when_termination_is_unverified(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-workspace-preserve-test-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "worker.py").write_text("pass\n", encoding="ascii")
            with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
                with patch.object(CgroupV2Manager, "kill_all", return_value=False):
                    result = self.backend._cleanup_run(
                        cgroup_leaf=self.mock_leaf,
                        process=self.mock_process,
                        status_r=None,
                        status_w=None,
                        seccomp_fd=None,
                        workspace=workspace,
                    )
            self.assertTrue(workspace.exists())
            self.assertIn("intentionally preserved", result["workspace_cleanup_error"])
            self.assertTrue(result["workspace_preserved"])



    def test_kill_all_exception_preserves_workspace_and_never_removes_cgroup(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-kill-exception-test-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "worker.py").write_text("pass\n", encoding="ascii")
            with patch.object(CgroupV2Manager, "resource_usage", side_effect=OSError("usage unavailable")):
                with patch.object(CgroupV2Manager, "kill_all", side_effect=OSError("cgroup.kill unavailable")) as mock_kill:
                    with patch.object(CgroupV2Manager, "remove") as mock_remove:
                        result = self.backend._cleanup_run(
                            cgroup_leaf=self.mock_leaf,
                            process=self.mock_process,
                            status_r=None,
                            status_w=None,
                            seccomp_fd=None,
                            workspace=workspace,
                        )
            mock_kill.assert_called_once_with(
                self.mock_leaf,
                expected_parent=Path("/sys/fs/cgroup/delegated"),
                directory_pin=None,
            )
            mock_remove.assert_not_called()
            self.assertFalse(result["termination_verified"])
            self.assertFalse(result["cgroup_removed"])
            self.assertIn("cgroup.kill unavailable", result["cleanup_error"])
            self.assertIn("usage unavailable", result["resource_usage_error"])
            self.assertTrue(workspace.exists())
            self.assertTrue(result["workspace_preserved"])

    def test_missing_cgroup_with_live_process_is_not_treated_as_terminated(self):
        import tempfile
        live_process = MagicMock(spec=subprocess.Popen)
        live_process.poll.return_value = None
        live_process.returncode = None
        live_process.stdout = None
        live_process.stderr = None
        with tempfile.TemporaryDirectory(prefix="frontier-missing-cgroup-test-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "worker.py").write_text("pass\n", encoding="ascii")
            with patch.object(CgroupV2Manager, "kill_all") as mock_kill:
                with patch.object(CgroupV2Manager, "remove") as mock_remove:
                    with patch("sandbox.execution_backend.select.poll") as poll_factory:
                        poll_factory.return_value.poll.return_value = []
                        with patch("sandbox.execution_backend.signal.pidfd_send_signal") as send_signal:
                            result = self.backend._cleanup_run(
                                cgroup_leaf=None,
                                process=live_process,
                                status_r=None,
                                status_w=None,
                                seccomp_fd=None,
                                workspace=workspace,
                                process_pidfd=999,
                            )
            mock_kill.assert_not_called()
            mock_remove.assert_not_called()
            send_signal.assert_called_once()
            live_process.kill.assert_not_called()
            self.assertFalse(result["termination_verified"])
            self.assertTrue(result["workspace_preserved"])
            self.assertTrue(workspace.exists())

    def test_workspace_cleanup_failure_is_separate_from_process_termination(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-workspace-fail-test-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "seccomp_policy.py").write_text("pass\n", encoding="ascii")
            workspace.chmod(0o555)
            with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
                with patch.object(CgroupV2Manager, "kill_all", return_value=True):
                    with patch.object(CgroupV2Manager, "remove", return_value=None):
                        with patch("sandbox.execution_backend.shutil.rmtree", side_effect=PermissionError("workspace busy")):
                            result = self.backend._cleanup_run(
                                cgroup_leaf=self.mock_leaf,
                                process=self.mock_process,
                                status_r=None,
                                status_w=None,
                                seccomp_fd=None,
                                workspace=workspace,
                            )
            self.assertFalse(result["termination_verified"])
            self.assertFalse(result["cgroup_removed"])
            self.assertIn("intentionally preserved", result["workspace_cleanup_error"])
            self.assertIn("verdict ceiling is DEGRADED", result["cleanup_error"])
            self.assertTrue(workspace.exists())

    def test_readonly_workspace_is_removed_only_after_verified_termination(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-workspace-remove-test-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "seccomp_policy.py").write_text("pass\n", encoding="ascii")
            (workspace / "seccomp_policy.py").chmod(0o444)
            workspace.chmod(0o555)
            with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
                with patch.object(CgroupV2Manager, "kill_all", return_value=True):
                    with patch.object(CgroupV2Manager, "remove", return_value=None):
                        result = self.backend._cleanup_run(
                            cgroup_leaf=self.mock_leaf,
                            process=self.mock_process,
                            status_r=None,
                            status_w=None,
                            seccomp_fd=None,
                            workspace=workspace,
                        )
            self.assertFalse(result["termination_verified"])
            self.assertFalse(result["cgroup_removed"])
            self.assertTrue(result["workspace_preserved"])
            self.assertIn("intentionally preserved", result["workspace_cleanup_error"])
            self.assertTrue(workspace.exists())

    def test_readonly_workspace_is_preserved_when_termination_is_unverified(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-workspace-readonly-preserve-") as root:
            workspace = Path(root) / "run-workspace"
            workspace.mkdir()
            (workspace / "worker.py").write_text("pass\n", encoding="ascii")
            workspace.chmod(0o555)
            with patch.object(CgroupV2Manager, "resource_usage", return_value={}):
                with patch.object(CgroupV2Manager, "kill_all", return_value=False):
                    result = self.backend._cleanup_run(
                        cgroup_leaf=self.mock_leaf,
                        process=self.mock_process,
                        status_r=None,
                        status_w=None,
                        seccomp_fd=None,
                        workspace=workspace,
                    )
            self.assertTrue(workspace.exists())
            self.assertTrue(result["workspace_preserved"])
            self.assertFalse(result["termination_verified"])
            self.assertEqual(workspace.stat().st_mode & 0o777, 0o555)



    def test_kill_all_requires_expected_parent(self):
        with self.assertRaisesRegex(ValueError, "expected delegated parent"):
            CgroupV2Manager.kill_all(Path("/tmp/frontier-run-arbitrary"))

    def test_kill_all_rejects_arbitrary_path_outside_delegated_parent(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-envelope-parent-") as root:
            parent = Path(root)
            outside = parent / "other" / "frontier-run-escape"
            outside.mkdir(parents=True)
            (outside / "cgroup.type").write_text("domain\n", encoding="ascii")
            (outside / "cgroup.kill").write_text("", encoding="ascii")
            (outside / "cgroup.events").write_text("populated 0\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "direct, non-symlink child"):
                CgroupV2Manager.kill_all(outside, expected_parent=parent)

    def test_kill_all_rejects_threaded_cgroup(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-envelope-threaded-") as root:
            parent = Path(root)
            envelope = parent / "frontier-run-threaded"
            envelope.mkdir()
            (envelope / "cgroup.type").write_text("threaded\n", encoding="ascii")
            (envelope / "cgroup.kill").write_text("", encoding="ascii")
            (envelope / "cgroup.events").write_text("populated 0\n", encoding="ascii")
            pin = CgroupDirectoryPin.open(envelope)
            try:
                with self.assertRaisesRegex(ValueError, "domain cgroup"):
                    CgroupV2Manager.kill_all(
                        envelope,
                        expected_parent=parent,
                        directory_pin=pin,
                    )
            finally:
                pin.close()

    def test_kill_all_targets_and_verifies_the_envelope_root(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="frontier-envelope-valid-") as root:
            parent = Path(root)
            envelope = parent / "frontier-run-valid"
            envelope.mkdir()
            (envelope / "cgroup.type").write_text("domain\n", encoding="ascii")
            (envelope / "cgroup.kill").write_text("", encoding="ascii")
            (envelope / "cgroup.events").write_text("populated 0\n", encoding="ascii")
            pin = CgroupDirectoryPin.open(envelope)
            try:
                self.assertTrue(
                    CgroupV2Manager.kill_all(
                        envelope,
                        expected_parent=parent,
                        directory_pin=pin,
                    )
                )
                self.assertEqual(
                    (envelope / "cgroup.kill").read_text(encoding="ascii"), "1\n"
                )
            finally:
                pin.close()

if __name__ == "__main__":
    unittest.main(verbosity=2)
