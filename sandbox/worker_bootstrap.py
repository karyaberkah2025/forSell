"""Trusted Python bootstrap; installs supervisor-compiled seccomp before worker code."""
from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import stat
import struct
import sys
from pathlib import Path


_WORKER_READY_MARKER = b"FRONTIER_WORKER_WAITING_V1\n"


class _SockFprog(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _assert_single_thread_before_lockdown() -> int:
    """Require a single-threaded interpreter before installing a per-thread seccomp filter."""
    try:
        lines = Path("/proc/self/status").read_text(
            encoding="ascii", errors="strict"
        ).splitlines()
    except OSError as exc:
        raise RuntimeError("cannot verify thread count before worker seccomp lockdown") from exc
    values = [line.split(":", 1)[1].strip() for line in lines if line.startswith("Threads:")]
    if len(values) != 1 or not values[0].isascii() or not values[0].isdecimal():
        raise RuntimeError("worker thread-count evidence is missing or malformed")
    count = int(values[0], 10)
    if count != 1:
        raise RuntimeError(
            f"worker seccomp lockdown requires exactly one thread before install; observed={count}"
        )
    return count


def _install_worker_filter_from_fd(
    fd: int,
    *,
    expected_sha256: str,
    expected_size: int,
) -> None:
    """Verify the sealed supervisor BPF bytes, then install before payload access."""
    if type(fd) is not int or fd < 0:
        raise ValueError("worker seccomp descriptor must be a non-negative exact fd")
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_size) is not int
        or expected_size <= 0
        or expected_size > 32768
        or expected_size % 8
    ):
        raise ValueError("expected worker seccomp digest/size is malformed")
    raw = bytearray()
    while True:
        block = os.read(fd, 65536)
        if not block:
            break
        raw.extend(block)
        if len(raw) > 32768:
            raise RuntimeError("worker seccomp BPF exceeds the accepted size")
    if not raw or len(raw) % 8:
        raise RuntimeError("worker seccomp BPF is empty or has invalid sock_filter alignment")
    if len(raw) != expected_size:
        raise RuntimeError(
            f"worker seccomp BPF size mismatch: expected={expected_size} actual={len(raw)}"
        )
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != expected_sha256:
        raise RuntimeError("worker seccomp BPF digest differs from trusted supervisor pin")
    count = len(raw) // 8
    if count > 4096:
        raise RuntimeError("worker seccomp BPF instruction count exceeds the limit")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, None, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "PR_SET_NO_NEW_PRIVS failed")
    PR_GET_NO_NEW_PRIVS = 39
    actual_no_new_privs = libc.prctl(PR_GET_NO_NEW_PRIVS, 0, None, 0, 0)
    if actual_no_new_privs != 1:
        err = ctypes.get_errno()
        raise OSError(
            err or 1,
            f"PR_GET_NO_NEW_PRIVS mismatch before filter: expected=1 actual={actual_no_new_privs}",
        )

    buffer = ctypes.create_string_buffer(bytes(raw))
    program = _SockFprog(count, ctypes.cast(buffer, ctypes.c_void_p))
    if libc.prctl(
        PR_SET_SECCOMP,
        SECCOMP_MODE_FILTER,
        ctypes.cast(ctypes.byref(program), ctypes.c_void_p),
        0,
        0,
    ) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "PR_SET_SECCOMP failed to install supervisor BPF")

    # The worker filter intentionally denies further prctl calls. Verify the
    # installed kernel state through procfs instead of issuing PR_GET_* after
    # the filter is active. The supervisor independently repeats these checks.
    status_lines = Path("/proc/self/status").read_text(
        encoding="ascii", errors="strict"
    ).splitlines()
    status = {}
    for line in status_lines:
        if ":" in line:
            key, value = line.split(":", 1)
            status[key] = value.strip()
    if status.get("NoNewPrivs") != "1" or status.get("Seccomp") != "2":
        raise RuntimeError("worker kernel status does not confirm NNP and seccomp filter")
    filters = status.get("Seccomp_filters", "0")
    if not filters.isdigit() or int(filters) < 1:
        raise RuntimeError("worker kernel status does not show an installed seccomp filter")


def _read_exact(fd: int, size: int) -> bytes:
    if type(fd) is not int or fd < 0 or type(size) is not int or size < 0:
        raise ValueError("payload read descriptor/size is invalid")
    result = bytearray()
    while len(result) < size:
        block = os.read(fd, min(65536, size - len(result)))
        if not block:
            raise RuntimeError(
                "supervisor closed payload channel before the complete frame arrived"
            )
        result.extend(block)
    return bytes(result)


def _read_payload_frame(
    fd: int,
    *,
    expected_sha256: str,
    expected_size: int,
) -> tuple[bytes, bytes]:
    """Read one bounded payload-only frame after external admission."""
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_size) is not int
        or expected_size < 9
        or expected_size > 12 * 1024 * 1024
    ):
        raise ValueError("expected payload digest/size is malformed or exceeds the limit")
    raw = _read_exact(fd, expected_size)
    if os.read(fd, 1):
        raise RuntimeError("payload channel contained bytes beyond the one-shot frame")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise RuntimeError("payload frame digest differs from supervisor pin")
    source_size, input_size = struct.unpack(">II", raw[:8])
    if (
        source_size <= 0
        or source_size > 1024 * 1024
        or input_size > 10 * 1024 * 1024
        or source_size + input_size + 8 != len(raw)
    ):
        raise RuntimeError("payload frame lengths are invalid")
    return raw[8 : 8 + source_size], raw[8 + source_size :]


def _create_sealed_input_fd(content: bytes) -> tuple[int, str, int]:
    """Create immutable input bytes without materializing a worker-visible path."""
    if type(content) is not bytes:
        raise TypeError("sealed worker input must be exact bytes")
    if not hasattr(os, "memfd_create"):
        raise RuntimeError("memfd_create is required for immutable worker input")
    required_names = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_WRITE",
                      "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_SEAL")
    missing = [name for name in required_names if not hasattr(fcntl, name)]
    if missing:
        raise RuntimeError(f"required memfd seal operations are unavailable: {missing}")

    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2)
    fd = os.memfd_create("frontier-worker-input", flags)
    try:
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write while creating sealed worker input")
            view = view[written:]

        required = (
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SEAL
        )
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
        actual = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if actual & required != required:
            raise RuntimeError(
                f"worker input seals did not read back: required=0x{required:x} actual=0x{actual:x}"
            )
        os.lseek(fd, 0, os.SEEK_SET)
        os.set_inheritable(fd, False)
        return fd, hashlib.sha256(content).hexdigest(), len(content)
    except Exception:
        os.close(fd)
        raise


def _close_inherited_fds(*, keep_fds: tuple[int, ...] = ()) -> tuple[int, ...]:
    """Close every descriptor above stdio except explicitly declared payload data FDs.

    The worker executes in this interpreter's address space. No supervisor,
    TCB, launcher, cgroup, or policy descriptor is part of the worker API.
    /proc is a mandatory Bubblewrap mount in this execution cell; inability to
    enumerate it is a hard failure rather than permission to run with unknown
    descriptors.
    """
    try:
        names = os.listdir("/proc/self/fd")
    except OSError as exc:
        raise RuntimeError(
            f"cannot enumerate inherited worker descriptors: {exc}"
        ) from exc

    keep = set()
    for fd in keep_fds:
        if type(fd) is not int or fd <= 2:
            raise ValueError("preserved worker descriptors must be exact integers above stdio")
        try:
            os.fstat(fd)
        except OSError as exc:
            raise RuntimeError(f"declared worker data descriptor {fd} is not open") from exc
        keep.add(fd)

    candidates = sorted(
        {
            int(name)
            for name in names
            if name.isascii() and name.isdecimal() and int(name) > 2
        }
    )
    closed: list[int] = []
    for fd in candidates:
        if fd in keep:
            continue
        try:
            os.close(fd)
        except OSError as exc:
            # The directory FD used by listdir() is closed before listdir()
            # returns and can therefore appear as a stale entry.
            if exc.errno != errno.EBADF:
                raise RuntimeError(
                    f"cannot close inherited worker descriptor {fd}: {exc}"
                ) from exc
        else:
            closed.append(fd)
    return tuple(closed)


def _assert_only_stdio_open() -> None:
    try:
        names = os.listdir("/proc/self/fd")
    except OSError as exc:
        raise RuntimeError("cannot verify worker descriptor allowlist") from exc
    extra: list[int] = []
    for name in names:
        if not name.isascii() or not name.isdecimal():
            continue
        fd = int(name)
        if fd <= 2:
            continue
        try:
            os.fstat(fd)
        except OSError as exc:
            # /proc/self/fd can include the short-lived descriptor used by
            # listdir(); it is already closed when listdir returns.
            if exc.errno == errno.EBADF:
                continue
            raise RuntimeError(
                f"cannot verify inherited worker descriptor {fd}: {exc}"
            ) from exc
        extra.append(fd)
    if extra:
        raise RuntimeError(f"worker inherited unexpected descriptors before admission: {sorted(extra)}")


def _verify_payload_channel(fd: int) -> None:
    """Require stdin to be a read-only pipe; it is the worker's only payload ingress."""
    try:
        file_status = os.fstat(fd)
        access_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    except OSError as exc:
        raise RuntimeError("worker payload channel descriptor is unavailable") from exc
    if not stat.S_ISFIFO(file_status.st_mode):
        raise RuntimeError("worker payload channel must be a pipe")
    if access_flags & os.O_ACCMODE != os.O_RDONLY:
        raise RuntimeError("worker payload channel must be read-only")


def _set_dumpable(value: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    ctypes.set_errno(0)
    if prctl(4, value, 0, 0, 0) < 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise OSError(error_number, f"PR_SET_DUMPABLE({value}) failed")
    actual = prctl(3, 0, 0, 0, 0)
    if actual != value:
        raise RuntimeError(
            f"worker dumpability read-back mismatch: expected={value} actual={actual}"
        )
    return int(actual)


def _announce_worker_ready() -> None:
    """Close inherited control descriptors and validate stdin before readiness."""
    _verify_payload_channel(0)
    _close_inherited_fds()
    _assert_only_stdio_open()
    written = os.write(1, _WORKER_READY_MARKER)
    if written != len(_WORKER_READY_MARKER):
        raise RuntimeError("short write on worker admission-ready marker")


_STACKED_MARKER = "--frontier-worker-stacked"
_EXPECTED_WORKER_LABEL = "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)"


def _ensure_worker_profile_stacked() -> None:
    """Require an explicit kernel stack transition before bootstrap or payload work."""
    if len(sys.argv) == 7 and sys.argv[-1] == _STACKED_MARKER:
        label = Path("/proc/self/attr/current").read_text(encoding="ascii").strip()
        if label != _EXPECTED_WORKER_LABEL:
            raise RuntimeError(
                "worker bootstrap did not enter the exact stacked AppArmor enforce profile: "
                + repr(label)
            )
        return
    if len(sys.argv) != 6:
        raise SystemExit(
            "bootstrap expects worker.py, payload SHA-256/size and worker BPF SHA-256/size"
        )
    try:
        library = ctypes.CDLL("libapparmor.so.1", use_errno=True)
        stack_onexec = library.aa_stack_onexec
        stack_onexec.argtypes = [ctypes.c_char_p]
        stack_onexec.restype = ctypes.c_int
    except (OSError, AttributeError) as exc:
        print(
            "FRONTIER_STACK_ONEXEC_ERROR=" + type(exc).__name__,
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(112) from exc
    ctypes.set_errno(0)
    if stack_onexec(b"frontier-ci-bwrap-worker") < 0:
        error_number = ctypes.get_errno() or errno.EIO
        print(
            f"FRONTIER_STACK_ONEXEC_ERRNO={error_number}",
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(111)
    script = str(Path(__file__).resolve())
    os.execv(
        sys.executable,
        [
            sys.executable, "-I", "-S", "-B", script,
            *sys.argv[1:], _STACKED_MARKER,
        ],
    )
    raise SystemExit(113)


def main() -> int:
    _ensure_worker_profile_stacked()
    if len(sys.argv) != 7 or sys.argv[-1] != _STACKED_MARKER:
        raise SystemExit("worker bootstrap stack-transition marker is missing")
    worker_name = Path(sys.argv[1]).name
    if worker_name != "worker.py":
        raise SystemExit("worker payload entrypoint name is invalid")
    expected_payload_sha256 = sys.argv[2]
    try:
        expected_payload_size = int(sys.argv[3], 10)
        expected_bpf_size = int(sys.argv[5], 10)
    except ValueError as exc:
        raise SystemExit("worker payload/BPF size argument is invalid") from exc
    expected_bpf_sha256 = sys.argv[4]

    # prctl(PR_SET_SECCOMP) applies to the calling thread. Refuse to proceed
    # if the trusted interpreter unexpectedly has any pre-existing threads.
    _assert_single_thread_before_lockdown()

    # The worker is intentionally dumpable only during the trusted bootstrap
    # phase so the supervisor can collect prelaunch evidence. This happens
    # before the production worker filter denies further prctl operations.
    _set_dumpable(1)

    # Verify the root-owned, digest-pinned worker filter before advertising
    # readiness. The untrusted source and input are not mounted in the worker.
    with Path("/run/frontier/worker-seccomp.bpf").open("rb") as filter_file:
        _install_worker_filter_from_fd(
            filter_file.fileno(),
            expected_sha256=expected_bpf_sha256,
            expected_size=expected_bpf_size,
        )

    # This marker is emitted only after AppArmor stacking and kernel lockdown.
    # The worker then blocks on a one-way payload pipe until the supervisor
    # independently verifies the live process and releases source/input bytes.
    _announce_worker_ready()
    source_bytes, input_bytes = _read_payload_frame(
        0,
        expected_sha256=expected_payload_sha256,
        expected_size=expected_payload_size,
    )

    # Close the one-shot supervisor channel before user code starts. User code
    # sees ordinary EOF on stdin, never a reusable control or credential FD.
    os.close(0)
    null_fd = os.open("/dev/null", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    if null_fd != 0:
        os.dup2(null_fd, 0)
        os.close(null_fd)

    source = source_bytes.decode("utf-8", "strict")
    frontier_input = json.loads(input_bytes.decode("utf-8", "strict"))
    input_fd, input_sha256, input_size = _create_sealed_input_fd(input_bytes)

    # Source execution is exclusively from the verified in-memory bytes.
    # Input provenance is retained in a fully sealed memfd, never a mutable path.
    payload_filename = "<frontier-memory:worker.py>"
    payload_code = compile(source, payload_filename, "exec")
    payload_namespace = {
        "__name__": "__main__",
        "__file__": payload_filename,
        "FRONTIER_INPUT": frontier_input,
        "FRONTIER_INPUT_FD": input_fd,
        "FRONTIER_INPUT_SHA256": input_sha256,
        "FRONTIER_INPUT_SIZE": input_size,
    }
    del source_bytes, input_bytes, source, frontier_input
    del expected_payload_sha256, expected_payload_size, expected_bpf_sha256, expected_bpf_size
    del worker_name, payload_filename, input_sha256, input_size
    _close_inherited_fds(keep_fds=(input_fd,))
    exec(payload_code, payload_namespace, payload_namespace)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
