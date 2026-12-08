"""Bounded process lifecycle for Lean/Lake tool invocations.

This is process supervision only, not a kernel sandbox. It bounds wall time and
captured output and kills the complete process group. Filesystem, network,
cgroup, and syscall isolation require a separately attested TCB.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import selectors
import signal
import subprocess
import time

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024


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
    """Run a tool in a fresh process group with bounded, drained output pipes."""
    if os.name != "posix" or not all(
        hasattr(os, name) for name in ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")
    ):
        raise RuntimeError("Lean process-group supervision requires POSIX waitid(WNOWAIT)")
    if (type(command) is not list or not command
            or any(type(part) is not str or not part for part in command)):
        raise ValueError("command must be a non-empty list of exact strings")
    if type(timeout_seconds) is not int or timeout_seconds < 1:
        raise ValueError("timeout_seconds must be a positive integer")
    if type(input_text) is not str or input_text:
        raise ValueError("Lean supervisor accepts no stdin payload")

    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = False
    deadline = time.monotonic() + timeout_seconds
    timed_out = False

    def leader_exited_without_reaping() -> bool:
        # WNOWAIT leaves the leader as a zombie, pinning its PID/PGID until
        # killpg has run. Popen.poll() here would reap it and open a PGID-reuse
        # race before descendant cleanup.
        observed = os.waitid(
            os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
        )
        return observed is not None and observed.si_pid == process.pid

    try:
        for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        while selector.get_map() or not leader_exited_without_reaping():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fileobj.fileno(), _READ_CHUNK_BYTES)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                target = streams[key.data]
                available = MAX_CAPTURE_BYTES - len(target)
                if available > 0:
                    target.extend(chunk[:available])
                if len(chunk) > available:
                    truncated = True
    finally:
        # The process group survives its leader if a tool daemonizes a child.
        # Always terminate remaining members before releasing supervisor state.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        for key in list(selector.get_map().values()):
            try:
                selector.unregister(key.fileobj)
            except (KeyError, ValueError):
                pass
        selector.close()
        for stream in (process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    return BoundedProcessResult(
        returncode=process.returncode,
        stdout=bytes(streams["stdout"]).decode("utf-8", "replace"),
        stderr=bytes(streams["stderr"]).decode("utf-8", "replace"),
        timed_out=timed_out,
        output_truncated=truncated,
    )
