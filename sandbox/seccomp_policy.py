"""Build FRONTIER Linux seccomp BPF policies using libseccomp.

The exported BPF is consumed by bubblewrap before it execs the sandbox command.
A second, stricter filter is installed by worker_bootstrap.py after Python starts.
This is defense-in-depth; namespaces, a minimal mount view and cgroup v2 remain
separate mandatory controls.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import hashlib
import os
import stat
try:
    import fcntl
except ImportError:  # Windows development host; this backend is Linux-guest only.
    fcntl = None  # type: ignore[assignment]
from typing import Iterable

SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000 | errno.EPERM
SCMP_CMP_EQ = 4
SCMP_CMP_MASKED_EQ = 7
PROT_EXEC = 0x4


class _ScmpArgCmp(ctypes.Structure):
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]

# Network syscalls and kernel interfaces that must not be available to a worker.
BASE_DENY_SYSCALLS = (
    "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
    "sendto", "recvfrom", "sendmsg", "recvmsg", "shutdown", "setsockopt", "getsockopt",
    "mount", "umount2", "pivot_root", "chroot", "setns", "unshare",
    # New mount API syscalls must not bypass the legacy mount/umount filter.
    "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount",
    "mount_setattr", "fspick",
    "ptrace", "process_vm_readv", "process_vm_writev",
    "pidfd_open", "pidfd_getfd", "pidfd_send_signal",
    "bpf", "perf_event_open", "keyctl", "add_key", "request_key",
    "open_by_handle_at", "name_to_handle_at", "userfaultfd",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load",
    "reboot", "swapon", "swapoff", "mknod", "mknodat",
)

# Applied after the interpreter starts, before any worker source is evaluated.
WORKER_DENY_SYSCALLS = BASE_DENY_SYSCALLS + (
    "execve", "execveat", "clone", "clone3", "fork", "vfork", "prctl",
)

# Mandatory controls must never disappear silently on a supported Linux target.
REQUIRED_BASE_DENY_SYSCALLS = frozenset({
    # Network, namespace, process-inspection and kernel attack-surface rules.
    "socket", "connect", "mount", "umount2", "pivot_root", "chroot",
    "setns", "unshare", "open_tree", "move_mount", "fsopen", "fsconfig",
    "fsmount", "mount_setattr", "fspick", "ptrace",
    "process_vm_readv", "process_vm_writev",
    "pidfd_open", "pidfd_getfd", "pidfd_send_signal",
    # io_uring must be mandatory: seccomp cannot mediate operations submitted
    # through an already-created ring as ordinary syscalls.
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # Kernel interfaces that would otherwise make the deny-list silently
    # incomplete when libseccomp cannot resolve a syscall name.
    "bpf", "perf_event_open", "keyctl", "add_key", "request_key",
    "open_by_handle_at", "name_to_handle_at", "userfaultfd",
    "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load",
})
REQUIRED_WORKER_DENY_SYSCALLS = REQUIRED_BASE_DENY_SYSCALLS | frozenset({
    "execve", "execveat", "clone", "clone3", "fork", "vfork", "prctl",
})

# Worker processes use an explicit, reviewed syscall allowlist. The base
# Bubblewrap filter remains a setup-oriented denylist; this second filter is
# inherited by payload code and denies every syscall not enumerated here.
WORKER_DEFAULT_ACTION = SCMP_ACT_ERRNO
WORKER_ALLOW_SYSCALLS = (
    "read", "write", "readv", "writev", "pread64", "pwrite64",
    "close", "close_range", "lseek", "fstat", "newfstatat", "statx",
    "getdents64", "openat", "readlink", "readlinkat", "access",
    "faccessat", "faccessat2", "dup", "dup2", "dup3", "fcntl", "pipe2",
    "munmap", "mremap", "brk", "madvise",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
    "futex", "set_tid_address", "set_robust_list", "rseq",
    "arch_prctl", "prlimit64", "getrandom", "clock_gettime",
    "clock_nanosleep", "nanosleep", "gettimeofday", "times",
    "getpid", "getppid", "gettid", "getuid", "geteuid", "getgid",
    "getegid", "sched_yield", "sched_getaffinity", "uname",
    "exit", "exit_group", "memfd_create", "ftruncate", "fsync",
    "fdatasync", "fchmod", "fchmodat", "chmod", "umask", "mkdir",
    "mkdirat", "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "link", "linkat", "symlink", "symlinkat", "getcwd", "chdir",
    "poll", "ppoll", "select", "pselect6", "epoll_create1",
    "epoll_ctl", "epoll_wait",
)
REQUIRED_WORKER_ALLOW_SYSCALLS = frozenset({
    "read", "write", "close", "lseek", "fstat", "newfstatat", "openat",
    "munmap", "brk", "rt_sigaction",
    "rt_sigprocmask", "rt_sigreturn", "futex", "getrandom",
    "clock_gettime", "exit", "exit_group", "memfd_create", "ftruncate",
    "fcntl", "close_range", "pread64", "set_tid_address",
    "set_robust_list", "rseq", "prlimit64",
})


class SeccompUnavailable(RuntimeError):
    pass


def _require_installed(installed: tuple[str, ...], required: frozenset[str]) -> None:
    missing = sorted(required - set(installed))
    if missing:
        raise SeccompUnavailable(f"required seccomp syscall rules were not installed: {missing}")


def _required_memfd_seals() -> int:
    if fcntl is None:
        raise SeccompUnavailable("fcntl seal operations are unavailable")
    names = ("F_SEAL_WRITE", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_SEAL")
    missing = [name for name in names if not hasattr(fcntl, name)]
    if missing:
        raise SeccompUnavailable(f"required memfd seals are unavailable: {missing}")
    return (
        fcntl.F_SEAL_WRITE
        | fcntl.F_SEAL_SHRINK
        | fcntl.F_SEAL_GROW
        | fcntl.F_SEAL_SEAL
    )


def apply_and_verify_memfd_seals(fd: int) -> int:
    """Apply every required seal, then independently read back F_GET_SEALS."""
    if fcntl is None:
        raise SeccompUnavailable("fcntl seal operations are unavailable")
    required = _required_memfd_seals()
    try:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
        actual = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    except OSError as exc:
        raise SeccompUnavailable(
            f"cannot apply/read required memfd seals: errno={exc.errno}: {exc}"
        ) from exc
    if actual & required != required:
        raise SeccompUnavailable(
            f"memfd seal verification failed: required=0x{required:x} actual=0x{actual:x}"
        )
    return actual


def verify_sealed_bpf_fd(
    fd: int,
    *,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
) -> tuple[str, int]:
    """Verify seals, BPF framing, digest and a zero read offset before Bubblewrap."""
    if fcntl is None:
        raise SeccompUnavailable("fcntl seal operations are unavailable")
    required = _required_memfd_seals()
    try:
        actual = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        st = os.fstat(fd)
    except OSError as exc:
        raise SeccompUnavailable(f"cannot inspect sealed BPF descriptor: {exc}") from exc
    if actual & required != required:
        raise SeccompUnavailable(
            f"BPF descriptor is not fully sealed: required=0x{required:x} actual=0x{actual:x}"
        )
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size % 8 or st.st_size > 32768:
        raise SeccompUnavailable("sealed BPF descriptor has invalid size or file type")
    if expected_size is not None and st.st_size != expected_size:
        raise SeccompUnavailable(
            f"sealed BPF size mismatch: expected={expected_size} actual={st.st_size}"
        )
    raw = os.pread(fd, st.st_size, 0)
    if len(raw) != st.st_size:
        raise SeccompUnavailable("short pread while verifying sealed BPF")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise SeccompUnavailable("sealed BPF SHA-256 differs from expected policy digest")
    try:
        os.lseek(fd, 0, os.SEEK_SET)
    except OSError as exc:
        raise SeccompUnavailable(f"cannot reset sealed BPF offset for Bubblewrap: {exc}") from exc
    return digest, st.st_size


def _add_nonexec_memory_allow_rules(
    lib: ctypes.CDLL,
    context: int,
) -> tuple[str, ...]:
    """Allow mmap/mprotect only when PROT_EXEC is absent.

    With a default-ERRNO profile, an explicit ERRNO rule is redundant and
    rejected by libseccomp. The safe formulation is the inverse: allow only
    non-executable memory transitions and let the default action reject all
    executable mappings/protections.
    """
    rule_add_array = getattr(lib, "seccomp_rule_add_array", None)
    if rule_add_array is None:
        raise SeccompUnavailable("libseccomp lacks seccomp_rule_add_array for W^X rules")
    rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_ScmpArgCmp),
    ]
    rule_add_array.restype = ctypes.c_int

    installed: list[str] = []
    for name in ("mmap", "mprotect", "pkey_mprotect"):
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            if name in {"mmap", "mprotect"}:
                raise SeccompUnavailable(
                    f"required executable-memory syscall cannot be resolved: {name}"
                )
            continue
        comparison = _ScmpArgCmp(2, SCMP_CMP_MASKED_EQ, PROT_EXEC, 0)
        result = rule_add_array(
            context, SCMP_ACT_ALLOW, number, 1, ctypes.byref(comparison)
        )
        if result != 0:
            raise SeccompUnavailable(
                f"libseccomp failed to add non-executable-only rule for {name}: {result}"
            )
        installed.append(f"{name}:NONEXEC_ONLY")
    return tuple(installed)



def _add_cloexec_ioctl_allow_rules(
    lib: ctypes.CDLL,
    context: int,
) -> tuple[str, ...]:
    """Permit only FIOCLEX/FIONCLEX ioctls needed for descriptor hygiene."""
    rule_add_array = getattr(lib, "seccomp_rule_add_array", None)
    if rule_add_array is None:
        raise SeccompUnavailable("libseccomp lacks seccomp_rule_add_array for CLOEXEC rules")
    rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_ScmpArgCmp),
    ]
    rule_add_array.restype = ctypes.c_int
    number = lib.seccomp_syscall_resolve_name(b"ioctl")
    if number < 0:
        raise SeccompUnavailable("required ioctl syscall cannot be resolved for FD hygiene")
    installed: list[str] = []
    for command, label in ((0x5451, "FIOCLEX"), (0x5450, "FIONCLEX")):
        comparison = _ScmpArgCmp(1, SCMP_CMP_EQ, command, 0)
        result = rule_add_array(
            context, SCMP_ACT_ALLOW, number, 1, ctypes.byref(comparison)
        )
        if result != 0:
            raise SeccompUnavailable(
                f"libseccomp failed to add restricted ioctl {label} rule: {result}"
            )
        installed.append(f"ioctl:{label}")
    return tuple(installed)


def _load_libseccomp() -> ctypes.CDLL:
    # Prefer the SONAME directly. This avoids invoking an external lookup tool
    # from inside the restricted worker bootstrap.
    try:
        lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError as first_error:
        library = ctypes.util.find_library("seccomp")
        if not library:
            raise SeccompUnavailable(f"libseccomp was not found: {first_error}") from first_error
        try:
            lib = ctypes.CDLL(library, use_errno=True)
        except OSError as exc:
            raise SeccompUnavailable(f"cannot load libseccomp: {exc}") from exc

    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_export_bpf.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    return lib


def _add_deny_rules(lib: ctypes.CDLL, context: int, syscall_names: Iterable[str]) -> tuple[str, ...]:
    installed: list[str] = []
    for name in syscall_names:
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            # The syscall may not exist on this architecture/kernel. Record and skip it.
            continue
        result = lib.seccomp_rule_add(context, SCMP_ACT_ERRNO, number, 0)
        if result != 0:
            raise SeccompUnavailable(f"libseccomp failed to add rule for {name}: {result}")
        installed.append(name)
    return tuple(installed)


def _add_allow_rules(lib: ctypes.CDLL, context: int, syscall_names: Iterable[str]) -> tuple[str, ...]:
    """Allow only named worker syscalls; every other syscall hits default action."""
    installed: list[str] = []
    for name in syscall_names:
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            raise SeccompUnavailable(
                f"worker allowlist syscall cannot be resolved for native ABI: {name}"
            )
        result = lib.seccomp_rule_add(context, SCMP_ACT_ALLOW, number, 0)
        if result != 0:
            raise SeccompUnavailable(f"libseccomp failed to add allow rule for {name}: {result}")
        installed.append(name)
    return tuple(installed)


def _build_filter_fd(
    syscall_names: Iterable[str],
    required: frozenset[str],
    *,
    label: str,
) -> tuple[int, str, tuple[str, ...]]:
    """Compile a deny policy in the trusted supervisor into a sealed BPF memfd."""
    if fcntl is None or not hasattr(os, "memfd_create"):
        raise SeccompUnavailable("memfd_create is required to pass a sealed BPF fd")
    lib = _load_libseccomp()
    default_action = WORKER_DEFAULT_ACTION if label == "worker" else SCMP_ACT_ALLOW
    context = lib.seccomp_init(default_action)
    if not context:
        raise SeccompUnavailable(f"seccomp_init failed for {label}")
    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2)
    fd = os.memfd_create(f"frontier-{label}-seccomp-bpf", flags)
    try:
        if label == "worker":
            installed = _add_allow_rules(lib, context, syscall_names)
            _require_installed(installed, REQUIRED_WORKER_ALLOW_SYSCALLS)
            if REQUIRED_WORKER_DENY_SYSCALLS.intersection(installed):
                raise SeccompUnavailable("worker allowlist contains a forbidden syscall")
        else:
            installed = _add_deny_rules(lib, context, syscall_names)
            _require_installed(installed, required)
        if label == "worker":
            installed += _add_nonexec_memory_allow_rules(lib, context)
            installed += _add_cloexec_ioctl_allow_rules(lib, context)
        result = lib.seccomp_export_bpf(context, fd)
        if result != 0:
            raise SeccompUnavailable(f"seccomp_export_bpf failed for {label}: {result}")
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.append(block)
        raw = b"".join(chunks)
        if not raw or len(raw) % 8 or len(raw) // 8 > 4096:
            raise SeccompUnavailable("exported seccomp BPF has invalid sock_filter size")
        digest = hashlib.sha256(raw).hexdigest()
        apply_and_verify_memfd_seals(fd)
        verified_digest, verified_size = verify_sealed_bpf_fd(
            fd, expected_sha256=digest, expected_size=len(raw)
        )
        if verified_digest != digest or verified_size != len(raw):
            raise SeccompUnavailable("sealed BPF descriptor differs from exported policy")
        return fd, digest, installed
    except Exception:
        os.close(fd)
        raise
    finally:
        lib.seccomp_release(context)


def build_bwrap_filter_fd() -> tuple[int, str, tuple[str, ...]]:
    """Return the sealed supervisor-compiled BPF for Bubblewrap's first layer."""
    return _build_filter_fd(
        BASE_DENY_SYSCALLS, REQUIRED_BASE_DENY_SYSCALLS, label="bwrap"
    )


def build_worker_filter_fd() -> tuple[int, str, tuple[str, ...]]:
    """Return the sealed worker lockdown BPF, compiled before sandbox launch."""
    return _build_filter_fd(
        WORKER_ALLOW_SYSCALLS, REQUIRED_WORKER_ALLOW_SYSCALLS, label="worker"
    )


def _install_additive_deny_filter(
    syscall_names: Iterable[str], required: frozenset[str], *,
    label: str, default_action: int = SCMP_ACT_ALLOW, allowlist: bool = False,
) -> tuple[str, ...]:
    """Install an additive seccomp filter; worker mode is default-deny."""
    if not sys_platform_linux():
        raise SeccompUnavailable(f"{label} is Linux-only")
    lib = _load_libseccomp()
    # PR_SET_NO_NEW_PRIVS is required for an unprivileged seccomp filter.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    PR_SET_NO_NEW_PRIVS = 38
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise SeccompUnavailable(f"PR_SET_NO_NEW_PRIVS failed: errno={err}")

    context = lib.seccomp_init(default_action)
    if not context:
        raise SeccompUnavailable(f"seccomp_init failed for {label}")
    try:
        installed = (
            _add_allow_rules(lib, context, syscall_names)
            if allowlist else _add_deny_rules(lib, context, syscall_names)
        )
        _require_installed(installed, required)
        if label == "worker lockdown":
            if REQUIRED_WORKER_DENY_SYSCALLS.intersection(installed):
                raise SeccompUnavailable("worker allowlist contains a forbidden syscall")
            installed += _add_nonexec_memory_allow_rules(lib, context)
            installed += _add_cloexec_ioctl_allow_rules(lib, context)
        _require_installed(installed, required)
        result = lib.seccomp_load(context)
        if result != 0:
            raise SeccompUnavailable(f"seccomp_load failed for {label}: {result}")
        return installed
    finally:
        lib.seccomp_release(context)


def install_worker_lockdown() -> tuple[str, ...]:
    """Install the production worker default-deny allowlist before payload code."""
    return _install_additive_deny_filter(
        WORKER_ALLOW_SYSCALLS, REQUIRED_WORKER_ALLOW_SYSCALLS,
        label="worker lockdown", default_action=WORKER_DEFAULT_ACTION, allowlist=True,
    )


def install_lifecycle_canary_lockdown() -> tuple[str, ...]:
    """Install a second base-deny filter for the trusted lifecycle harness.

    This profile deliberately does NOT install the production worker's
    fork/clone/exec denials, because the source-controlled lifecycle harness
    must create a detached descendant to test cgroup.kill. It still applies
    the mandatory base denials (network, mount, namespace manipulation,
    ptrace, kernel interfaces, and related controls).

    IMPORTANT: libseccomp is initialized with SCMP_ACT_ALLOW. This is a
    deny-list profile, not a syscall allow-list. It is suitable only for the
    trusted, fixed lifecycle test harness, never for user-supplied worker code.
    """
    return _install_additive_deny_filter(
        BASE_DENY_SYSCALLS, REQUIRED_BASE_DENY_SYSCALLS, label="lifecycle canary lockdown"
    )


def sys_platform_linux() -> bool:
    import sys
    return sys.platform.startswith("linux")
