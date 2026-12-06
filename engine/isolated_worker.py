"""OS-isolated execution for the fixed Research Core method registry.

The worker accepts JSON data and a registered method identifier only. On Linux it
combines process resource limits, Landlock write confinement, seccomp network/kernel
syscall denial, and no_new_privs. It is defense in depth, not a VM or a claim that
all host data is confidential from trusted application code.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from typing import Any

_MAX_REQUEST_BYTES = 8 * 1024 * 1024
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_WORKER_WALL_SECONDS = 35
_WORKER_CPU_SECONDS = 28
_WORKER_ADDRESS_SPACE_BYTES = 1024 * 1024 * 1024
_WORKER_FILE_BYTES = 64 * 1024 * 1024
_RESPONSE_SCHEMA = "FORESELL-ISOLATED-WORKER-RESPONSE-1"
_REQUEST_SCHEMA = "FORESELL-ISOLATED-WORKER-REQUEST-1"


class IsolatedWorkerError(RuntimeError):
    """The isolated worker could not execute or verify its response."""


def _set_parent_resource_limits() -> None:
    """Apply hard limits before the isolated Python interpreter starts."""
    import resource

    limits = (
        (resource.RLIMIT_CORE, 0, 0),
        (resource.RLIMIT_CPU, _WORKER_CPU_SECONDS, _WORKER_CPU_SECONDS + 1),
        (resource.RLIMIT_AS, _WORKER_ADDRESS_SPACE_BYTES, _WORKER_ADDRESS_SPACE_BYTES),
        (resource.RLIMIT_FSIZE, _WORKER_FILE_BYTES, _WORKER_FILE_BYTES),
        (resource.RLIMIT_NOFILE, 64, 64),
    )
    for resource_id, soft, hard in limits:
        resource.setrlimit(resource_id, (soft, hard))
    os.umask(0o077)


def _install_no_new_privileges() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_ulong, ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    # Linux PR_SET_NO_NEW_PRIVS: descendants cannot gain privilege through exec.
    if prctl(38, 1, 0, 0, 0) != 0:
        code = ctypes.get_errno()
        raise IsolatedWorkerError("PR_SET_NO_NEW_PRIVS failed: " + os.strerror(code))


def _install_landlock(write_directory: str) -> dict[str, Any]:
    """Allow read/execute on the host filesystem but writes only below write_directory."""
    if not hasattr(os, "O_PATH") or not sys.platform.startswith("linux"):
        raise IsolatedWorkerError("Landlock filesystem confinement requires Linux O_PATH support")

    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long

    # Landlock syscall numbers are part of the Linux generic syscall table on
    # supported x86_64 and arm64 runners.
    version = syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1))
    if version < 1:
        code = ctypes.get_errno()
        raise IsolatedWorkerError(
            "Landlock ABI is unavailable: " + (os.strerror(code) if code else "unsupported kernel")
        )

    class RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    class PathBeneathAttr(ctypes.Structure):
        _fields_ = [
            ("allowed_access", ctypes.c_uint64),
            ("parent_fd", ctypes.c_int32),
        ]

    execute = 1 << 0
    write_file = 1 << 1
    read_file = 1 << 2
    read_dir = 1 << 3
    remove_dir = 1 << 4
    remove_file = 1 << 5
    make_char = 1 << 6
    make_dir = 1 << 7
    make_reg = 1 << 8
    make_sock = 1 << 9
    make_fifo = 1 << 10
    make_block = 1 << 11
    make_sym = 1 << 12
    refer = (1 << 13) if version >= 2 else 0
    truncate = (1 << 14) if version >= 3 else 0
    ioctl_dev = (1 << 15) if version >= 5 else 0

    read_only = execute | read_file | read_dir
    write_capable = (
        read_only | write_file | remove_dir | remove_file | make_char |
        make_dir | make_reg | make_sock | make_fifo | make_block | make_sym |
        refer | truncate | ioctl_dev
    )
    attr = RulesetAttr(write_capable)
    ruleset_fd = syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if ruleset_fd < 0:
        code = ctypes.get_errno()
        raise IsolatedWorkerError("Landlock ruleset creation failed: " + os.strerror(code))

    root_fd = os.open("/", os.O_PATH | os.O_CLOEXEC)
    temp_fd = os.open(write_directory, os.O_PATH | os.O_CLOEXEC)
    try:
        for parent_fd, rights in ((root_fd, read_only), (temp_fd, write_capable)):
            rule = PathBeneathAttr(rights, parent_fd)
            result = syscall(445, ruleset_fd, 1, ctypes.byref(rule), 0)
            if result != 0:
                code = ctypes.get_errno()
                raise IsolatedWorkerError("Landlock rule installation failed: " + os.strerror(code))
        if syscall(446, ruleset_fd, 0) != 0:
            code = ctypes.get_errno()
            raise IsolatedWorkerError("Landlock restrict_self failed: " + os.strerror(code))
    finally:
        os.close(root_fd)
        os.close(temp_fd)
        os.close(ruleset_fd)

    return {
        "enabled": True,
        "abi_version": int(version),
        "filesystem_reads": "host-readable-filesystem",
        "filesystem_writes": "temporary-worker-directory-only",
    }


def _install_seccomp() -> dict[str, Any]:
    """Deny networking and high-risk kernel interfaces after trusted imports load."""
    library_name = ctypes.util.find_library("seccomp")
    if not library_name:
        raise IsolatedWorkerError("libseccomp is not installed; isolated execution fails closed")
    library = ctypes.CDLL(library_name, use_errno=True)
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
    ]
    library.seccomp_rule_add.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_release.restype = None

    action_allow = 0x7FFF0000
    action_errno = 0x00050000 | errno.EPERM
    context = library.seccomp_init(action_allow)
    if not context:
        raise IsolatedWorkerError("libseccomp could not allocate a filter context")

    denied = (
        "socket", "socketpair", "connect", "accept", "accept4", "bind", "listen",
        "sendto", "recvfrom", "sendmsg", "recvmsg", "socketcall",
        "ptrace", "mount", "umount2", "pivot_root", "setns", "unshare",
        "bpf", "perf_event_open", "keyctl", "add_key", "request_key",
        "init_module", "finit_module", "delete_module", "reboot", "kexec_load",
        "open_by_handle_at", "iopl", "ioperm",
    )
    installed = []
    try:
        for name in denied:
            number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0:
                continue
            result = library.seccomp_rule_add(context, action_errno, number, 0)
            if result != 0:
                raise IsolatedWorkerError("could not deny syscall " + name)
            installed.append(name)
        if "socket" not in installed or "connect" not in installed:
            raise IsolatedWorkerError("seccomp could not resolve mandatory network syscalls")
        if library.seccomp_load(context) != 0:
            code = ctypes.get_errno()
            raise IsolatedWorkerError(
                "seccomp filter load failed: " + (os.strerror(code) if code else "unknown error")
            )
    finally:
        library.seccomp_release(context)

    return {
        "enabled": True,
        "denied_syscalls": installed,
        "network_syscalls_denied": True,
        "privilege_and_kernel_interfaces_denied": True,
    }


def _worker_main() -> int:
    project_root = str(Path(__file__).resolve().parent.parent)
    if project_root not in sys.path:
        sys.path.insert(0, project_root)

    # Load all application modules before Landlock/seccomp are engaged. The
    # worker only dispatches the closed built-in registry; JSON never supplies code.
    import engine.experiment_runner as experiment_runner
    import engine.exact_math  # noqa: F401
    import engine.pbe  # noqa: F401
    import engine.pbe_verifier  # noqa: F401
    import engine.scientific_methods  # noqa: F401
    from engine.artifact_store import canonicalize_to_bytes, parse_json_strict

    temporary_directory = os.environ.get("FORESELL_WORKER_TEMP")
    if not temporary_directory or not Path(temporary_directory).is_dir():
        raise IsolatedWorkerError("worker temporary directory is missing")

    _install_no_new_privileges()
    filesystem_policy = _install_landlock(temporary_directory)
    syscall_policy = _install_seccomp()

    raw = sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1)
    if len(raw) > _MAX_REQUEST_BYTES:
        raise IsolatedWorkerError("worker request exceeds the 8 MiB limit")
    request = parse_json_strict(raw)
    if (type(request) is not dict
            or set(request) != {"schema", "method", "inputs", "parameters", "seed"}
            or request.get("schema") != _REQUEST_SCHEMA
            or type(request.get("method")) is not str
            or type(request.get("inputs")) is not list
            or type(request.get("parameters")) is not dict
            or (request.get("seed") is not None and type(request.get("seed")) is not int)):
        raise IsolatedWorkerError("worker request does not match the strict protocol")

    result_envelope = experiment_runner.execute_isolated_builtin(
        request["method"], request["inputs"], request["parameters"], request["seed"],
    )
    response = {
        "schema": _RESPONSE_SCHEMA,
        "ok": True,
        "result": result_envelope,
        "isolation": {
            "profile": "linux_subprocess_landlock_seccomp_v1",
            "isolated": True,
            "no_new_privs": True,
            "filesystem": filesystem_policy,
            "syscalls": syscall_policy,
            "resource_limits": {
                "cpu_seconds": _WORKER_CPU_SECONDS,
                "address_space_bytes": _WORKER_ADDRESS_SPACE_BYTES,
                "file_bytes": _WORKER_FILE_BYTES,
                "open_files": 64,
            },
        },
    }
    encoded = canonicalize_to_bytes(response)
    if len(encoded) > _MAX_RESPONSE_BYTES:
        raise IsolatedWorkerError("worker response exceeds the 8 MiB limit")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


def _worker_entrypoint() -> int:
    try:
        return _worker_main()
    except Exception as exc:
        try:
            from engine.artifact_store import canonicalize_to_bytes
            response = {
                "schema": _RESPONSE_SCHEMA,
                "ok": False,
                "error": {"type": type(exc).__name__, "message": str(exc)[:2000]},
            }
            sys.stdout.buffer.write(canonicalize_to_bytes(response))
            sys.stdout.buffer.flush()
            return 0
        except Exception:
            sys.stderr.write(type(exc).__name__ + ": " + str(exc)[:1000] + "\n")
            return 2


def run_isolated_method(
    method: str,
    inputs: list[Any],
    parameters: dict[str, Any],
    seed: int | None,
) -> tuple[Any, dict[str, Any]]:
    """Execute one known method in a resource-bounded Linux child process."""
    if not sys.platform.startswith("linux"):
        raise IsolatedWorkerError("Research Core isolated execution currently requires Linux")
    if type(method) is not str or type(inputs) is not list or type(parameters) is not dict:
        raise IsolatedWorkerError("invalid isolated method dispatch arguments")

    from engine.artifact_store import canonicalize_to_bytes, parse_json_strict
    from engine.experiment_runner import decode_experiment_result

    request = canonicalize_to_bytes({
        "schema": _REQUEST_SCHEMA,
        "method": method,
        "inputs": inputs,
        "parameters": parameters,
        "seed": seed,
    })
    if len(request) > _MAX_REQUEST_BYTES:
        raise IsolatedWorkerError("isolated worker request exceeds the 8 MiB limit")

    script = Path(__file__).resolve()
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "TMPDIR": "",
        "PYTHONHASHSEED": "0",
        "PYTHONIOENCODING": "utf-8",
        "LC_ALL": "C.UTF-8",
        "FORESELL_WORKER_TEMP": "",
    }
    for key in ("ELAN_HOME", "LEAN_PATH", "LEAN_SRC_PATH"):
        if key in os.environ:
            environment[key] = os.environ[key]

    with tempfile.TemporaryDirectory(prefix="forsell-isolated-") as directory:
        environment["TMPDIR"] = directory
        environment["FORESELL_WORKER_TEMP"] = directory
        command = [sys.executable, "-I", "-B", str(script)]
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=directory,
                env=environment,
                close_fds=True,
                start_new_session=True,
                preexec_fn=_set_parent_resource_limits,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise IsolatedWorkerError(
                "could not start isolated worker: " + type(exc).__name__
            ) from exc

        try:
            stdout, stderr = process.communicate(request, timeout=_WORKER_WALL_SECONDS)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise IsolatedWorkerError(
                f"isolated worker exceeded the {_WORKER_WALL_SECONDS}-second wall-time limit"
            ) from exc

    if len(stdout) > _MAX_RESPONSE_BYTES:
        raise IsolatedWorkerError("isolated worker response exceeds the 8 MiB limit")
    if process.returncode != 0:
        detail = stderr.decode("utf-8", errors="replace")[:1000]
        raise IsolatedWorkerError(
            "isolated worker exited with status " + str(process.returncode) + ": " + detail
        )
    try:
        response = parse_json_strict(stdout)
    except Exception as exc:
        raise IsolatedWorkerError("isolated worker returned malformed JSON") from exc
    if type(response) is not dict or response.get("schema") != _RESPONSE_SCHEMA:
        raise IsolatedWorkerError("isolated worker returned an unknown response schema")
    if response.get("ok") is not True:
        error = response.get("error")
        if type(error) is dict:
            raise IsolatedWorkerError(
                str(error.get("type", "WorkerError")) + ": "
                + str(error.get("message", "isolated worker rejected the request"))[:1500]
            )
        raise IsolatedWorkerError("isolated worker rejected the request")
    if set(response) != {"schema", "ok", "result", "isolation"}:
        raise IsolatedWorkerError("isolated worker response contains unexpected fields")
    isolation = response["isolation"]
    if (type(isolation) is not dict
            or isolation.get("profile") != "linux_subprocess_landlock_seccomp_v1"
            or isolation.get("isolated") is not True
            or isolation.get("no_new_privs") is not True
            or isolation.get("filesystem", {}).get("enabled") is not True
            or isolation.get("syscalls", {}).get("network_syscalls_denied") is not True):
        raise IsolatedWorkerError("worker did not confirm the required isolation profile")
    return decode_experiment_result(response["result"]), isolation


if __name__ == "__main__":
    raise SystemExit(_worker_entrypoint())
