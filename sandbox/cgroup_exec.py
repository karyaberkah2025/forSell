"""Trusted pre-exec shim: join a delegated cgroup before starting Bubblewrap."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import platform
import stat
import sys
from pathlib import Path

try:
    import resource
except ImportError:  # Windows host; this helper executes only inside a Linux guest.
    resource = None  # type: ignore[assignment]


def _running_interpreter_identity() -> dict[str, object]:
    """Measure the interpreter from inside the process that will exec Bubblewrap."""
    executable_link = os.readlink("/proc/self/exe")
    fd = os.open("/proc/self/exe", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        before = os.fstat(fd)
        digest = hashlib.sha256()
        offset = 0
        while offset < before.st_size:
            block = os.pread(fd, min(1024 * 1024, before.st_size - offset), offset)
            if not block:
                raise RuntimeError("short read hashing the running interpreter")
            digest.update(block)
            offset += len(block)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise RuntimeError("running interpreter identity changed during measurement")
        return {
            "sys_version": sys.version,
            "sys_executable": sys.executable,
            "proc_self_exe": executable_link,
            "st_dev": before.st_dev,
            "st_ino": before.st_ino,
            "size": before.st_size,
            "sha256": digest.hexdigest(),
            "uname": platform.uname()._asdict(),
        }
    finally:
        os.close(fd)


def _verify_running_interpreter(expected_sha256: str, expected_dev: int, expected_ino: int) -> dict[str, object]:
    """Fail closed unless this process is the exact enrolled interpreter inode."""
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_dev) is not int
        or type(expected_ino) is not int
        or expected_dev < 0
        or expected_ino < 0
    ):
        raise ValueError("runtime interpreter identity pins are malformed")
    observed = _running_interpreter_identity()
    if (
        observed["sha256"] != expected_sha256
        or observed["st_dev"] != expected_dev
        or observed["st_ino"] != expected_ino
    ):
        raise RuntimeError(
            "RT-88 interpreter identity mismatch: "
            + json.dumps(observed, sort_keys=True, separators=(",", ":"))
        )
    return observed


def _verify_worker_seccomp_fd(fd: int, expected_sha256: str, expected_size: int) -> None:
    """Revalidate the sealed BPF input immediately before execing Bubblewrap."""
    if type(fd) is not int or fd < 3:
        raise ValueError("worker seccomp fd must be a positive descriptor >= 3")
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_size) is not int
        or expected_size <= 0
        or expected_size > 32768
        or expected_size % 8
    ):
        raise ValueError("worker seccomp digest/size pins are malformed")
    required = (
        getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
        | getattr(fcntl, "F_SEAL_GROW", 0x0004)
        | getattr(fcntl, "F_SEAL_SEAL", 0x0001)
    )
    try:
        actual_seals = fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034))
        st = os.fstat(fd)
    except OSError as exc:
        raise RuntimeError(f"cannot inspect worker seccomp fd: {exc}") from exc
    if actual_seals & required != required:
        raise RuntimeError(
            f"worker seccomp fd lacks required seals: required=0x{required:x} actual=0x{actual_seals:x}"
        )
    if not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
        raise RuntimeError(
            f"worker seccomp fd size/type mismatch: expected={expected_size} actual={st.st_size}"
        )
    raw = os.pread(fd, expected_size, 0)
    if len(raw) != expected_size or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise RuntimeError("worker seccomp fd digest/length verification failed")
    os.lseek(fd, 0, os.SEEK_SET)


def _verify_root_owned_bootstrap_fd(
    fd: int, expected_sha256: str, expected_size: int
) -> None:
    """Verify the root-owned immutable bootstrap bytes before Bubblewrap copies them."""
    if type(fd) is not int or fd < 3:
        raise ValueError("worker bootstrap fd must be a descriptor >= 3")
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_size) is not int
        or expected_size <= 0
        or expected_size > 1024 * 1024
    ):
        raise ValueError("worker bootstrap digest/size pins are malformed")
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or (before.st_mode & 0o022)
            or before.st_size != expected_size
        ):
            raise RuntimeError("worker bootstrap fd is not root-owned immutable pinned content")
        raw = os.pread(fd, expected_size, 0)
        after = os.fstat(fd)
    except OSError as exc:
        raise RuntimeError(f"cannot inspect worker bootstrap fd: {exc}") from exc
    fingerprint_before = (
        before.st_dev, before.st_ino, before.st_size,
        before.st_mtime_ns, before.st_ctime_ns,
    )
    fingerprint_after = (
        after.st_dev, after.st_ino, after.st_size,
        after.st_mtime_ns, after.st_ctime_ns,
    )
    if (
        len(raw) != expected_size
        or fingerprint_before != fingerprint_after
        or hashlib.sha256(raw).hexdigest() != expected_sha256
    ):
        raise RuntimeError("worker bootstrap fd digest/identity verification failed")
    os.lseek(fd, 0, os.SEEK_SET)


def apply_resource_limits(cpu_seconds: int, memory_bytes: int, file_size_bytes: int) -> None:
    """Apply per-process limits beneath the authoritative cgroup v2 controls."""
    values = (cpu_seconds, memory_bytes, file_size_bytes)
    if any(type(value) is not int or value <= 0 for value in values):
        raise ValueError("CPU, address-space, and file-size limits must be positive exact integers")
    if resource is None:
        raise RuntimeError("POSIX resource limits are unavailable; execute this helper only inside a Linux guest")
    requested = (
        (resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1), "RLIMIT_CPU"),
        (resource.RLIMIT_AS, (memory_bytes, memory_bytes), "RLIMIT_AS"),
        (resource.RLIMIT_FSIZE, (file_size_bytes, file_size_bytes), "RLIMIT_FSIZE"),
        (resource.RLIMIT_CORE, (0, 0), "RLIMIT_CORE"),
        (resource.RLIMIT_NOFILE, (64, 64), "RLIMIT_NOFILE"),
    )
    for resource_id, expected, name in requested:
        resource.setrlimit(resource_id, expected)
        actual = resource.getrlimit(resource_id)
        if actual != expected:
            raise RuntimeError(
                f"{name} read-back mismatch: expected={expected!r} actual={actual!r}"
            )


def _verified_fd_exec(fd: int, command: list[str], expected_sha256: str,
                      expected_dev: int, expected_ino: int) -> None:
    """Execute the exact previously opened executable after revalidating its FD."""
    if os.execve not in getattr(os, "supports_fd", set()):
        raise RuntimeError("os.execve(fd, ...) is unavailable; refusing pathname fallback")
    if type(fd) is not int or fd < 0:
        raise ValueError("executable FD must be a non-negative exact integer")
    if (
        not isinstance(expected_sha256, str)
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_dev) is not int
        or type(expected_ino) is not int
        or expected_dev < 0
        or expected_ino < 0
    ):
        raise ValueError("executable FD identity pins are malformed")

    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not (before.st_mode & 0o111):
        raise RuntimeError("executable FD is not a regular executable file")
    if before.st_dev != expected_dev or before.st_ino != expected_ino:
        raise RuntimeError("executable FD device/inode differs from the parent pin")
    if before.st_size <= 0 or before.st_size > 128 * 1024 * 1024:
        raise RuntimeError("executable FD size is outside the accepted range")

    digest = hashlib.sha256()
    offset = 0
    while offset < before.st_size:
        block = os.pread(fd, min(1024 * 1024, before.st_size - offset), offset)
        if not block:
            raise RuntimeError("short read while hashing executable FD")
        digest.update(block)
        offset += len(block)

    after = os.fstat(fd)
    fingerprint_before = (
        before.st_dev, before.st_ino, before.st_size,
        before.st_mtime_ns, before.st_ctime_ns,
    )
    fingerprint_after = (
        after.st_dev, after.st_ino, after.st_size,
        after.st_mtime_ns, after.st_ctime_ns,
    )
    if fingerprint_before != fingerprint_after:
        raise RuntimeError("executable FD changed while being verified")
    if digest.hexdigest() != expected_sha256:
        raise RuntimeError("executable FD SHA-256 differs from the parent pin")
    if not command:
        raise ValueError("execution command is missing")

    # CLOEXEC prevents the trusted executable handle leaking into Bubblewrap's
    # child environment. Linux execve(fd, ...) still resolves the pinned inode.
    os.set_inheritable(fd, False)
    os.execve(fd, command, {
        "PATH": "/usr/local/bin:/usr/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    })


def main() -> int:
    if len(sys.argv) < 7 or sys.argv[2] != "--":
        print(
            "usage: cgroup_exec.py CGROUP_DIR -- CPU_SECONDS MEMORY_BYTES "
            "FILE_SIZE_BYTES --exec-fd FD SHA256 DEV INO "
            "--worker-seccomp-fd FD SHA256 SIZE "
            "--worker-bootstrap-fd FD SHA256 SIZE COMMAND...",
            file=sys.stderr,
        )
        return 125
    try:
        cgroup_dir = Path(sys.argv[1])
        cpu_seconds = int(sys.argv[3])
        memory_bytes = int(sys.argv[4])
        file_size_bytes = int(sys.argv[5])
        arguments = sys.argv[6:]

        exec_fd: int | None = None
        worker_seccomp_fd: int | None = None
        worker_bootstrap_fd: int | None = None
        expected_sha256: str | None = None
        expected_dev: int | None = None
        expected_ino: int | None = None
        execution_mode = arguments[0] if arguments else None
        if execution_mode == "--runtime-interpreter-pin":
            if len(arguments) < 18 or arguments[4] != "--exec-fd":
                raise ValueError("FD execution requires an enrolled runtime-interpreter pin")
            runtime_sha256 = arguments[1]
            runtime_dev = int(arguments[2], 10)
            runtime_ino = int(arguments[3], 10)
            runtime_identity = _verify_running_interpreter(
                runtime_sha256, runtime_dev, runtime_ino
            )
            print(
                "FRONTIER_RUNTIME_INTERPRETER="
                + json.dumps(runtime_identity, sort_keys=True, separators=(",", ":")),
                file=sys.stderr,
                flush=True,
            )
            arguments = arguments[4:]
            execution_mode = arguments[0]
        if execution_mode == "--exec-fd":
            if (
                len(arguments) < 14
                or arguments[5] != "--worker-seccomp-fd"
                or arguments[9] != "--worker-bootstrap-fd"
            ):
                raise ValueError(
                    "FD execution requires pinned executable, worker seccomp and trusted bootstrap descriptors"
                )
            exec_fd = int(arguments[1], 10)
            expected_sha256 = arguments[2]
            expected_dev = int(arguments[3], 10)
            expected_ino = int(arguments[4], 10)
            worker_seccomp_fd = int(arguments[6], 10)
            worker_seccomp_sha256 = arguments[7]
            worker_seccomp_size = int(arguments[8], 10)
            worker_bootstrap_fd = int(arguments[10], 10)
            worker_bootstrap_sha256 = arguments[11]
            worker_bootstrap_size = int(arguments[12], 10)
            command = arguments[13:]
        elif execution_mode == "--fixed-canary":
            # Explicit opt-in for repository-owned fixed canaries only. Worker
            # execution must use --exec-fd; a missing mode never falls back.
            command = arguments[1:]
        else:
            raise ValueError("execution mode must be --exec-fd or --fixed-canary")
        if not command:
            raise ValueError("execution command is missing")

        # Trusted setup only: the worker does not start until this process joins
        # the supervisor-created cgroup and applies its per-process limits.
        (cgroup_dir / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
        apply_resource_limits(cpu_seconds, memory_bytes, file_size_bytes)

        if exec_fd is not None:
            assert expected_sha256 is not None
            assert expected_dev is not None
            assert expected_ino is not None
            assert worker_seccomp_fd is not None
            assert worker_seccomp_sha256 is not None
            assert worker_seccomp_size is not None
            assert worker_bootstrap_fd is not None
            assert worker_bootstrap_sha256 is not None
            assert worker_bootstrap_size is not None
            if len({exec_fd, worker_seccomp_fd, worker_bootstrap_fd}) != 3:
                raise ValueError("executable, worker seccomp and bootstrap fds must be distinct")
            _verify_worker_seccomp_fd(
                worker_seccomp_fd, worker_seccomp_sha256, worker_seccomp_size
            )
            _verify_root_owned_bootstrap_fd(
                worker_bootstrap_fd, worker_bootstrap_sha256, worker_bootstrap_size
            )
            os.set_inheritable(worker_seccomp_fd, True)
            os.set_inheritable(worker_bootstrap_fd, True)
            _verified_fd_exec(
                exec_fd, command, expected_sha256, expected_dev, expected_ino
            )
        else:
            # Compatibility path for fixed repository-owned lifecycle canaries.
            # Production backend launches must use --exec-fd and have no fallback.
            os.execvpe(command[0], command, {
                "PATH": "/usr/local/bin:/usr/bin",
                "HOME": "/tmp",
                "LANG": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            })
    except Exception as exc:
        print(f"cgroup pre-exec failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 125
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
