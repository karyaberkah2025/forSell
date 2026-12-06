"""Atomic Linux clone3 enrollment into a pinned cgroup-v2 directory.

This primitive deliberately has no fork/Popen fallback. Callers must treat
ENOSYS, EPERM, EINVAL, and unsupported kernels as a hard admission failure.
The returned pidfd is acquired atomically with process creation.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import platform
import socket
import subprocess
import array
import struct
import signal
import stat
from dataclasses import dataclass
from typing import Mapping, Sequence

from sandbox.fd_hygiene import close_fds, cmsg_cloexec_flag, extract_scm_rights_fds


_CLONE_PIDFD = 0x00001000
_CLONE_INTO_CGROUP = 0x200000000
_SUPPORTED_ARCHES = {"x86_64", "aarch64", "riscv64"}
_CLONE3_SYSCALL = 435


class Clone3Unavailable(RuntimeError):
    """Atomic cgroup/pidfd enrollment is unavailable; execution must not fall back."""


class _CloneArgs(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("pidfd", ctypes.c_uint64),
        ("child_tid", ctypes.c_uint64),
        ("parent_tid", ctypes.c_uint64),
        ("exit_signal", ctypes.c_uint64),
        ("stack", ctypes.c_uint64),
        ("stack_size", ctypes.c_uint64),
        ("tls", ctypes.c_uint64),
        ("set_tid", ctypes.c_uint64),
        ("set_tid_size", ctypes.c_uint64),
        ("cgroup", ctypes.c_uint64),
    ]


# Linux UAPI struct clone_args v0 ends at cgroup and is exactly 11 u64s.
_CLONE_ARGS_V0_SIZE = 88
if ctypes.sizeof(_CloneArgs) != _CLONE_ARGS_V0_SIZE:
    raise RuntimeError(
        f"clone_args ABI mismatch: expected {_CLONE_ARGS_V0_SIZE}, got {ctypes.sizeof(_CloneArgs)}"
    )


@dataclass(frozen=True)
class EnrolledChild:
    pid: int
    pidfd: int


def _validate_exec(executable: str, argv: Sequence[str], env: Mapping[str, str]) -> None:
    if type(executable) is not str or not executable.startswith("/") or "\0" in executable:
        raise ValueError("executable must be an absolute NUL-free path")
    if not argv or any(type(item) is not str or "\0" in item for item in argv):
        raise ValueError("argv must contain NUL-free strings")
    if argv[0] != executable:
        raise ValueError("argv[0] must equal executable")
    for key, value in env.items():
        if (
            type(key) is not str
            or not key
            or "=" in key
            or "\0" in key
            or type(value) is not str
            or "\0" in value
        ):
            raise ValueError("environment contains an invalid key/value")


def validate_clone3_target(cgroup_fd: int) -> None:
    """Require a domain leaf with no enabled child controllers.

    Linux clone3(CLONE_INTO_CGROUP) returns EBUSY when the target cgroup has
    domain controllers enabled in cgroup.subtree_control, and EOPNOTSUPP for
    a domain-invalid target. The caller must pass the leaf, not the envelope
    root which distributes controllers to descendants.
    """
    st = os.fstat(cgroup_fd)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("cgroup_fd must refer to a directory")
    type_fd = os.open("cgroup.type", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=cgroup_fd)
    subtree_fd = os.open(
        "cgroup.subtree_control",
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        dir_fd=cgroup_fd,
    )
    try:
        cgroup_type = os.read(type_fd, 128).decode("ascii", "strict").strip()
        subtree_control = os.read(subtree_fd, 4096).decode("ascii", "strict").strip()
    finally:
        os.close(type_fd)
        os.close(subtree_fd)
    if cgroup_type != "domain":
        raise Clone3Unavailable(
            f"clone3 target must be domain cgroup; observed cgroup.type={cgroup_type!r}"
        )
    if subtree_control:
        raise Clone3Unavailable(
            "clone3 target must be a leaf with empty cgroup.subtree_control; "
            f"enabled controllers={subtree_control!r}"
        )


def _invoke_clone3(args: _CloneArgs) -> int:
    if platform.machine() not in _SUPPORTED_ARCHES:
        raise Clone3Unavailable(f"clone3 syscall number is not validated for {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    result = syscall(
        ctypes.c_long(_CLONE3_SYSCALL),
        ctypes.byref(args),
        ctypes.c_size_t(ctypes.sizeof(args)),
    )
    if result < 0:
        error = ctypes.get_errno()
        reasons = {
            errno.ENOSYS: "kernel does not implement clone3",
            errno.EPERM: "seccomp or privilege policy denied clone3",
            errno.EACCES: "caller lacks cgroup.procs placement authority",
            errno.EINVAL: "clone_args or requested flags are invalid",
            errno.E2BIG: "kernel clone_args ABI size is incompatible",
            errno.EBUSY: "target cgroup has a domain controller enabled",
            errno.EOPNOTSUPP: "target cgroup is domain-invalid or unsupported",
            errno.ENOSPC: "kernel resource limit prevents process creation",
            errno.EAGAIN: "process/thread resource limit prevents process creation",
        }
        if error in reasons:
            raise Clone3Unavailable(
                f"clone3 admission BLOCKED [{errno.errorcode.get(error, error)}]: {reasons[error]}"
            ) from OSError(error, os.strerror(error))
        raise OSError(error, os.strerror(error))
    return int(result)


class NativeEnrolledProcess:
    """Popen-compatible handle for a child launched by the native C helper."""

    def __init__(self, launcher_process: subprocess.Popen, pid: int, pidfd: int):
        self._launcher_process = launcher_process
        self.pid = pid
        self.pidfd = pidfd
        self.stdin = launcher_process.stdin
        self.stdout = launcher_process.stdout
        self.stderr = launcher_process.stderr

    @property
    def returncode(self):
        return self._launcher_process.returncode

    def poll(self):
        result = self._launcher_process.poll()
        if result is not None:
            self.close()
        return result

    def wait(self, timeout=None):
        result = self._launcher_process.wait(timeout=timeout)
        self.close()
        return result

    def kill(self):
        if self.poll() is None:
            if not hasattr(signal, "pidfd_send_signal"):
                raise Clone3Unavailable("pidfd_send_signal is unavailable; refusing PID-based kill")
            signal.pidfd_send_signal(self.pidfd, signal.SIGKILL, None, 0)

    def terminate(self):
        if self.poll() is None:
            if not hasattr(signal, "pidfd_send_signal"):
                raise Clone3Unavailable("pidfd_send_signal is unavailable; refusing PID-based signal")
            signal.pidfd_send_signal(self.pidfd, signal.SIGTERM, None, 0)

    def kill_launcher(self):
        if self._launcher_process.poll() is None:
            self._launcher_process.kill()

    def close(self):
        if self.pidfd >= 0:
            os.close(self.pidfd)
            self.pidfd = -1


def validate_launch_fd_contract(
    *,
    cgroup_fd: int,
    executable_fd: int,
    launcher_fd: int | None = None,
    keep_fds: Sequence[int] = (),
) -> tuple[int, ...]:
    """Validate descriptor roles before any clone3 launcher side effect.

    FD 3 is reserved by the native launcher protocol. The three privileged
    input roles must be exact, distinct descriptors, and the worker allowlist
    must not alias any of them or contain duplicate/reserved descriptors.
    """
    core = [("cgroup_fd", cgroup_fd), ("executable_fd", executable_fd)]
    if launcher_fd is not None:
        core.append(("launcher_fd", launcher_fd))
    for role, fd in core:
        if type(fd) is not int:
            raise ValueError(f"{role} must be one of the exact FDs")
        if fd == 3:
            raise ValueError("FD 3 is reserved by the native launcher protocol")
        if fd < 0:
            raise ValueError(f"{role} must be a non-negative exact FD")
        if fd < 4:
            raise ValueError(f"{role} must be an FD >= 4")
    core_values = [fd for _role, fd in core]
    if len(set(core_values)) != len(core_values):
        raise ValueError("cgroup, executable, and launcher FDs must be distinct")

    if type(keep_fds) not in (tuple, list):
        raise ValueError("keep_fds must be an explicit tuple or list of exact FDs")
    values = tuple(keep_fds)
    for fd in values:
        if type(fd) is not int:
            raise ValueError("keep_fds must contain exact FDs")
        if fd == 3:
            raise ValueError("FD 3 is reserved by the native launcher protocol")
        if fd < 0:
            raise ValueError("keep_fds contains a negative descriptor")
        if fd < 4:
            raise ValueError("keep_fds must contain only FDs >= 4")
    if len(set(values)) != len(values):
        raise ValueError("keep_fds contains duplicate descriptors")
    if any(fd in set(core_values) for fd in values):
        raise ValueError("keep_fds must not include cgroup, executable, or launcher FDs")
    return values


def _prepare_launch_fd_contract(
    *,
    cgroup_fd: int,
    executable_fd: int,
    launcher_fd: int | None,
    keep_fds: Sequence[int],
) -> tuple[int, int, int | None, tuple[int, ...], int]:
    """Normalize reserved FD 3 to a private CLOEXEC duplicate above FD 3."""
    if type(keep_fds) not in (tuple, list):
        validate_launch_fd_contract(
            cgroup_fd=cgroup_fd,
            executable_fd=executable_fd,
            launcher_fd=launcher_fd,
            keep_fds=keep_fds,
        )
    keep_values = tuple(keep_fds)
    raw_values = [cgroup_fd, executable_fd]
    if launcher_fd is not None:
        raw_values.append(launcher_fd)
    raw_values.extend(keep_values)
    if any(type(fd) is not int for fd in raw_values):
        validate_launch_fd_contract(
            cgroup_fd=cgroup_fd,
            executable_fd=executable_fd,
            launcher_fd=launcher_fd,
            keep_fds=keep_values,
        )
    if any(fd < 0 for fd in raw_values):
        validate_launch_fd_contract(
            cgroup_fd=cgroup_fd,
            executable_fd=executable_fd,
            launcher_fd=launcher_fd,
            keep_fds=keep_values,
        )
    if 3 not in raw_values:
        values = validate_launch_fd_contract(
            cgroup_fd=cgroup_fd,
            executable_fd=executable_fd,
            launcher_fd=launcher_fd,
            keep_fds=keep_values,
        )
        return cgroup_fd, executable_fd, launcher_fd, values, -1

    # Preserve alias detection before duplicating FD 3: two roles that refer
    # to the same original descriptor must not become distinct after dup().
    sentinel = max(raw_values) + 1

    def remap_reserved(fd: int) -> int:
        return sentinel if fd == 3 else fd

    validate_launch_fd_contract(
        cgroup_fd=remap_reserved(cgroup_fd),
        executable_fd=remap_reserved(executable_fd),
        launcher_fd=(
            remap_reserved(launcher_fd) if launcher_fd is not None else None
        ),
        keep_fds=tuple(remap_reserved(fd) for fd in keep_values),
    )
    duplicate_fd = fcntl.fcntl(3, fcntl.F_DUPFD_CLOEXEC, 4)

    def use_duplicate(fd: int) -> int:
        return duplicate_fd if fd == 3 else fd

    effective_cgroup_fd = use_duplicate(cgroup_fd)
    effective_executable_fd = use_duplicate(executable_fd)
    effective_launcher_fd = (
        use_duplicate(launcher_fd) if launcher_fd is not None else None
    )
    effective_keep_fds = tuple(use_duplicate(fd) for fd in keep_values)
    try:
        values = validate_launch_fd_contract(
            cgroup_fd=effective_cgroup_fd,
            executable_fd=effective_executable_fd,
            launcher_fd=effective_launcher_fd,
            keep_fds=effective_keep_fds,
        )
    except BaseException:
        os.close(duplicate_fd)
        raise
    return (
        effective_cgroup_fd,
        effective_executable_fd,
        effective_launcher_fd,
        values,
        duplicate_fd,
    )


def launch_with_native_clone3(
    *,
    launcher_path: str,
    cgroup_fd: int,
    executable_fd: int,
    argv: Sequence[str],
    uid: int,
    gid: int,
    keep_fds: Sequence[int],
    env: Mapping[str, str],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    launcher_fd: int | None = None,
    start_new_session: bool = True,
) -> NativeEnrolledProcess:
    """Launch through the native C helper; no Python code runs in the clone3 child."""
    if type(launcher_path) is not str or not os.path.isabs(launcher_path):
        raise ValueError("native launcher path must be absolute")
    if not argv:
        raise ValueError("argv must not be empty")
    _validate_exec(argv[0], argv, env)
    if type(uid) is not int or uid < 0 or type(gid) is not int or gid < 0:
        raise ValueError("worker uid/gid must be nonnegative exact integers")

    (
        cgroup_fd,
        executable_fd,
        launcher_fd,
        fd_values,
        owned_reserved_fd,
    ) = _prepare_launch_fd_contract(
        cgroup_fd=cgroup_fd,
        executable_fd=executable_fd,
        launcher_fd=launcher_fd,
        keep_fds=keep_fds,
    )
    parent_sock = None
    child_sock = None
    error_r = -1
    error_w = -1
    process = None
    try:
        validate_clone3_target(cgroup_fd)
        parent_sock, child_sock = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        error_r, error_w = os.pipe2(getattr(os, "O_CLOEXEC", 0))
        command = [
            launcher_path,
            "--cgroup-fd", str(cgroup_fd),
            "--exec-fd", str(executable_fd),
            "--notify-fd", str(child_sock.fileno()),
            "--error-fd", str(error_w),
            "--uid", str(uid),
            "--gid", str(gid),
        ]
        for fd in fd_values:
            command.extend(("--keep-fd", str(fd)))
        command.extend(("--", *argv))
        inherited = tuple(
            sorted(set(
                (cgroup_fd, executable_fd, child_sock.fileno(), error_w, *fd_values)
                + ((launcher_fd,) if launcher_fd is not None else ())
            ))
        )
        process = subprocess.Popen(
            command,
            executable=(f"/proc/self/fd/{launcher_fd}" if launcher_fd is not None else None),
            stdin=stdin,
            start_new_session=start_new_session,
            stdout=stdout,
            stderr=stderr,
            close_fds=True,
            pass_fds=inherited,
            env=dict(env),
        )
        child_sock.close()
        os.close(error_w)
        error_w = -1
        payload, ancillary, flags, _address = parent_sock.recvmsg(
            8,
            socket.CMSG_SPACE(4 * array.array("i").itemsize),
            cmsg_cloexec_flag(),
        )
        received_fds = extract_scm_rights_fds(ancillary)
        try:
            if (
                flags & getattr(socket, "MSG_CTRUNC", 0)
                or flags & getattr(socket, "MSG_TRUNC", 0)
                or len(payload) != 8
                or len(received_fds) != 1
            ):
                process.wait()
                error_bytes = os.read(error_r, 4)
                error_number = struct.unpack("i", error_bytes)[0] if len(error_bytes) == 4 else None
                raise Clone3Unavailable(
                    f"native clone3 launcher failed before enrollment; errno={error_number}"
                )
            pid, _status = struct.unpack("ii", payload)
            if pid <= 0:
                process.wait()
                raise Clone3Unavailable("native launcher returned an invalid child PID")
            received_pidfd = received_fds.pop()
            return NativeEnrolledProcess(process, pid, received_pidfd)
        finally:
            close_fds(received_fds)
    except Exception:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        raise
    finally:
        if parent_sock is not None:
            parent_sock.close()
        if child_sock is not None:
            child_sock.close()
        if error_r >= 0:
            os.close(error_r)
        if error_w >= 0:
            os.close(error_w)
        if owned_reserved_fd >= 0:
            os.close(owned_reserved_fd)


def clone3_into_cgroup(
    *,
    cgroup_fd: int,
    executable: str,
    argv: Sequence[str],
    env: Mapping[str, str],
) -> EnrolledChild:
    """Deprecated unsafe Python-child path; use launch_with_native_clone3()."""
    raise Clone3Unavailable(
        "Python must not resume after raw clone3 in a multithreaded process; "
        "use the native C launcher path"
    )
