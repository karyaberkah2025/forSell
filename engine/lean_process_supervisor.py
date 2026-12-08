"""Bounded process lifecycle for Lean/Lake tool invocations.

This is process supervision only, not a kernel sandbox. It bounds wall time and
captured output and kills the complete process group on timeout. Filesystem,
network, cgroup, and syscall isolation require a separately attested TCB.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import tempfile

MAX_CAPTURE_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class BoundedProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    output_truncated: bool


def run_bounded_process(
    command: list[str],
    *,
    cwd: str | None,
    env: dict[str, str],
    timeout_seconds: int,
    input_text: str = "",
) -> BoundedProcessResult:
    """Run one tool in a fresh process group with bounded file-backed logs."""
    if os.name != "posix":
        raise RuntimeError("Lean process-group supervision requires a POSIX host")
    if (type(command) is not list or not command
            or any(type(part) is not str or not part for part in command)):
        raise ValueError("command must be a non-empty list of exact strings")
    if type(timeout_seconds) is not int or timeout_seconds < 1:
        raise ValueError("timeout_seconds must be a positive integer")
    if type(input_text) is not str:
        raise TypeError("input_text must be an exact string")

    def apply_file_limit() -> None:
        import resource
        resource.setrlimit(
            resource.RLIMIT_FSIZE, (MAX_CAPTURE_BYTES, MAX_CAPTURE_BYTES)
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    with tempfile.TemporaryDirectory(prefix="forsell-lean-supervisor-") as directory:
        stdout_path = Path(directory) / "stdout.log"
        stderr_path = Path(directory) / "stderr.log"
        timed_out = False
        with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
            process = subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
                close_fds=True,
                preexec_fn=apply_file_limit,
            )
            try:
                process.communicate(
                    input=input_text.encode("utf-8"),
                    timeout=timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
            returncode = process.returncode

        stdout_bytes = stdout_path.read_bytes()
        stderr_bytes = stderr_path.read_bytes()
        truncated = (
            len(stdout_bytes) >= MAX_CAPTURE_BYTES
            or len(stderr_bytes) >= MAX_CAPTURE_BYTES
        )
        return BoundedProcessResult(
            returncode=returncode,
            stdout=stdout_bytes.decode("utf-8", "replace"),
            stderr=stderr_bytes.decode("utf-8", "replace"),
            timed_out=timed_out,
            output_truncated=truncated,
        )
