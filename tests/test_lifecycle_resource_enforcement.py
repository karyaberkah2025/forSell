"""Runtime enforcement tests for delegated CPU, memory, and pids controllers."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from sandbox.execution_backend import CgroupV2Manager, SandboxLimits


def _manager() -> CgroupV2Manager:
    parent = os.environ.get("FRONTIER_CGROUP_PARENT")
    if not parent:
        pytest.skip("FRONTIER_CGROUP_PARENT is not set")
    manager = CgroupV2Manager(parent)
    check = manager.inspect()
    assert check.status == "PASS", check.detail
    return manager


def _launch(manager: CgroupV2Manager, limits: SandboxLimits, code: str,
            *, address_space_limit: int | None = None, disable_swap: bool = False):
    leaf = manager.create("r5-" + os.urandom(8).hex(), limits)
    if disable_swap:
        swap_max = leaf / "memory.swap.max"
        try:
            if not swap_max.is_file():
                raise RuntimeError("memory.swap.max is unavailable; cannot isolate cgroup OOM from swap")
            swap_max.write_text("0\n", encoding="ascii")
            observed_swap_max = swap_max.read_text(encoding="ascii").strip()
            if observed_swap_max != "0":
                raise RuntimeError(f"memory.swap.max read-back mismatch: {observed_swap_max!r}")
        except Exception:
            manager.remove(leaf)
            raise
    helper = Path(__file__).resolve().parents[1] / "sandbox" / "cgroup_exec.py"
    memory_rlimit = address_space_limit or limits.memory_max_bytes
    command = [
        sys.executable, "-I", str(helper), str(leaf), "--",
        str(limits.cpu_time_seconds), str(memory_rlimit),
        str(limits.file_size_max_bytes),
        "--fixed-canary", sys.executable, "-I", "-S", "-c", code,
    ]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
    )
    return leaf, proc


def _read_kv(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) == 2:
            result[fields[0]] = int(fields[1], 10)
    return result


def _cleanup(manager: CgroupV2Manager, leaf: Path, proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        manager.kill_all(leaf, timeout=3.0)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    populated = "populated 1" in (leaf / "cgroup.events").read_text(encoding="ascii").splitlines()
    if populated:
        assert manager.kill_all(leaf, timeout=3.0), f"unverified orphan cgroup: {leaf}"
    manager.remove(leaf)


def test_cpu_quota_causes_observable_kernel_throttling():
    manager = _manager()
    limits = SandboxLimits(
        cpu_quota_us=10_000,
        cpu_period_us=100_000,
        cpu_time_seconds=10,
        wall_time_seconds=8.0,
    )
    code = (
        "import time; end=time.monotonic()+1.0; x=0\n"
        "while time.monotonic()<end: x=(x+1)%1000003\n"
        "print('CPU_BURN_COMPLETE', flush=True)\n"
    )
    leaf, proc = _launch(manager, limits, code)
    try:
        stdout, stderr = proc.communicate(timeout=8.0)
        cpu_stat = _read_kv(leaf / "cpu.stat")
        assert proc.returncode == 0, stderr.decode("utf-8", "replace")
        assert b"CPU_BURN_COMPLETE" in stdout
        assert cpu_stat.get("nr_periods", 0) > 0, cpu_stat
        assert cpu_stat.get("nr_throttled", 0) > 0, cpu_stat
        assert cpu_stat.get("throttled_usec", 0) > 0, cpu_stat
        observed = (leaf / "cpu.max").read_text(encoding="ascii").strip()
        assert observed == "10000 100000", observed
        print(f"CPU_LIMIT_EVIDENCE cpu.max={observed!r} cpu.stat={cpu_stat!r}", flush=True)
    finally:
        _cleanup(manager, leaf, proc)


def test_pids_max_denies_excess_process_creation():
    manager = _manager()
    limits = SandboxLimits(pids_max=4, cpu_time_seconds=10, wall_time_seconds=8.0)
    code = (
        "import errno, subprocess, sys\n"
        "kids=[]; denied=False\n"
        "try:\n"
        " for i in range(32):\n"
        "  try: kids.append(subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(30)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True))\n"
        "  except OSError as e:\n"
        "   if e.errno != errno.EAGAIN: raise\n"
        "   denied=True; print('PIDS_LIMIT_DENIED', len(kids), flush=True); break\n"
        " if not denied: raise SystemExit(7)\n"
        "finally:\n"
        " for p in kids:\n"
        "  try: p.terminate()\n"
        "  except ProcessLookupError: pass\n"
        " for p in kids:\n"
        "  try: p.wait(timeout=2)\n"
        "  except Exception: p.kill(); p.wait()\n"
    )
    leaf, proc = _launch(manager, limits, code)
    try:
        stdout, stderr = proc.communicate(timeout=8.0)
        events = _read_kv(leaf / "pids.events")
        observed_max = (leaf / "pids.max").read_text(encoding="ascii").strip()
        assert proc.returncode == 0, stderr.decode("utf-8", "replace")
        assert b"PIDS_LIMIT_DENIED" in stdout, stdout.decode("utf-8", "replace")
        assert observed_max == "4", observed_max
        assert events.get("max", 0) > 0, events
        print(f"PIDS_LIMIT_EVIDENCE pids.max={observed_max!r} pids.events={events!r} output={stdout.decode('utf-8', 'replace').strip()!r}", flush=True)
    finally:
        _cleanup(manager, leaf, proc)


def test_memory_max_triggers_cgroup_oom_kill_not_only_rlimit():
    manager = _manager()
    limits = SandboxLimits(
        memory_max_bytes=96 * 1024 * 1024,
        cpu_time_seconds=10,
        wall_time_seconds=8.0,
    )
    code = "blocks=[]\nwhile True: blocks.append(bytearray(16*1024*1024))\n"
    # Keep RLIMIT_AS well above memory.max to prove cgroup enforcement.
    leaf, proc = _launch(
        manager, limits, code,
        address_space_limit=2 * 1024 * 1024 * 1024,
        disable_swap=True,
    )
    try:
        _stdout, stderr = proc.communicate(timeout=8.0)
        events = _read_kv(leaf / "memory.events")
        swap_max = (leaf / "memory.swap.max").read_text(encoding="ascii").strip()
        assert swap_max == "0", swap_max
        assert (leaf / "memory.oom.group").read_text(encoding="ascii").strip() == "1"
        print(f"MEMORY_LIMIT_EVIDENCE memory.max={(leaf / 'memory.max').read_text().strip()!r} memory.swap.max={swap_max!r} memory.events={events!r} returncode={proc.returncode}", flush=True)
        assert proc.returncode == -signal.SIGKILL, (
            f"expected cgroup OOM SIGKILL, got {proc.returncode}; "
            f"memory.events={events}; stderr={stderr.decode('utf-8', 'replace')}"
        )
        assert events.get("oom_kill", 0) > 0, events
        assert events.get("max", 0) > 0, events
    finally:
        _cleanup(manager, leaf, proc)
