"""Cgroup-v2 primitive integration test; deliberately does not require Bubblewrap."""
from __future__ import annotations

import os
import selectors
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from sandbox.execution_backend import CgroupV2Manager, LinuxOSEvidenceCollector, SandboxLimits


def _readiness_line(proc: subprocess.Popen[bytes], timeout: float) -> tuple[bytes | None, bytes]:
    assert proc.stdout is not None and proc.stderr is not None
    selector = selectors.DefaultSelector()
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)
    selector.register(stdout_fd, selectors.EVENT_READ, "stdout")
    selector.register(stderr_fd, selectors.EVENT_READ, "stderr")
    stdout_buffer = bytearray()
    stderr_buffer = bytearray()
    deadline = time.monotonic() + timeout
    ready: bytes | None = None
    try:
        while time.monotonic() < deadline and ready is None:
            if proc.poll() is not None and not selector.get_map():
                break
            for key, _ in selector.select(timeout=0.05):
                try:
                    chunk = os.read(key.fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    stdout_buffer.extend(chunk)
                    if b"\n" in stdout_buffer:
                        ready, _rest = bytes(stdout_buffer).split(b"\n", 1)
                else:
                    stderr_buffer.extend(chunk)
    finally:
        selector.close()
    return ready, bytes(stderr_buffer)


def _host_cgroup_path(pid: int) -> str:
    raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii")
    for line in raw.splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    raise RuntimeError(f"unified cgroup path missing for pid {pid}")


def test_cgroup_primitive_termination():
    parent = os.environ.get("FRONTIER_CGROUP_PARENT")
    if not parent:
        pytest.skip("FRONTIER_CGROUP_PARENT is not set")

    manager = CgroupV2Manager(parent)
    check = manager.inspect()
    if check.status != "PASS":
        pytest.skip(f"delegated cgroup v2 unavailable: {check.detail}")

    limits = SandboxLimits()
    run_id = f"primitive-{uuid.uuid4().hex}"
    leaf: Path | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        leaf = manager.create(run_id, limits)
        repo_root = Path(__file__).resolve().parents[1]
        cgroup_exec = repo_root / "sandbox" / "cgroup_exec.py"
        harness = repo_root / "sandbox" / "lifecycle_primitive_harness.py"
        command = [
            sys.executable, str(cgroup_exec), str(leaf), "--",
            str(limits.cpu_time_seconds), str(limits.memory_max_bytes), str(limits.file_size_max_bytes),
            "--fixed-canary", sys.executable, str(harness),
        ]
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
        ready, stderr = _readiness_line(proc, timeout=5.0)
        if ready is None or not ready.startswith(b"HARNESS_READY: descendant_pid="):
            pytest.fail(f"fixed harness did not become ready; stderr={stderr.decode('utf-8', 'replace')}")

        ready_fields = dict(
            field.split("=", 1)
            for field in ready.decode("ascii", "strict").split()[1:]
            if "=" in field
        )
        descendant_pid = int(ready_fields["descendant_pid"])
        actual_path = _host_cgroup_path(descendant_pid)
        expected_path = LinuxOSEvidenceCollector._expected_cgroup_path_for_leaf(leaf)
        if actual_path != expected_path:
            pytest.fail(
                f"descendant membership mismatch: expected exact {expected_path!r}, got {actual_path!r}"
            )

        # The supervisor is outside this delegated leaf and is the only actor
        # allowed to request cgroup.kill, verify populated=0, and remove the leaf.
        pin = manager.directory_pin(leaf)
        assert pin is not None
        killed = manager.kill_all(
            leaf, timeout=3.0, expected_parent=manager.parent, directory_pin=pin
        )
        if not killed:
            pytest.fail(f"cgroup.kill did not produce populated 0; orphan retained at {leaf}")
        proc.wait(timeout=2.0)
        manager.remove(leaf)
        manager.release_pin(leaf)
        leaf = None
    finally:
        termination_verified = leaf is None
        if leaf is not None:
            try:
                pin = manager.directory_pin(leaf)
                if pin is None:
                    raise RuntimeError("retained cgroup pin is missing during primitive cleanup")
                termination_verified = manager.kill_all(
                    leaf, timeout=3.0, expected_parent=manager.parent, directory_pin=pin
                )
                if termination_verified:
                    manager.remove(leaf)
                    manager.release_pin(leaf)
                    leaf = None
                else:
                    print(f"UNVERIFIED_ORPHAN_CGROUP: {leaf}", file=sys.stderr)
            except Exception as exc:
                print(f"UNVERIFIED_ORPHAN_CGROUP: {leaf}: {type(exc).__name__}: {exc}", file=sys.stderr)
        if proc is not None and proc.poll() is None and not termination_verified:
            try:
                proc.kill()  # best-effort leader only; does not prove descendant cleanup
                proc.wait(timeout=2.0)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
