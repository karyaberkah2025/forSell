"""Regression tests for supervisor-compiled worker seccomp and RT-33 startup."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import struct
import select
import shutil
import signal
import site
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from sandbox.execution_backend import SandboxExecutionBackend, SandboxLimits
from sandbox.seccomp_policy import (
    SeccompUnavailable,
    REQUIRED_WORKER_DENY_SYSCALLS,
    REQUIRED_WORKER_ALLOW_SYSCALLS,
    WORKER_ALLOW_SYSCALLS,
    _add_allow_rules,
    WORKER_DEFAULT_ACTION,
    SCMP_ACT_ERRNO,
    apply_and_verify_memfd_seals,
    build_worker_filter_fd,
    verify_sealed_bpf_fd,
)


def test_apply_resource_limits_reads_back_every_effective_value(monkeypatch):
    from sandbox import cgroup_exec

    observed = {}

    def fake_setlimit(resource_id, pair):
        observed[resource_id] = pair

    def fake_getlimit(resource_id):
        return observed[resource_id]

    monkeypatch.setattr(cgroup_exec.resource, "setrlimit", fake_setlimit)
    monkeypatch.setattr(cgroup_exec.resource, "getrlimit", fake_getlimit)
    cgroup_exec.apply_resource_limits(10, 256 * 1024 * 1024, 8 * 1024 * 1024)
    assert observed[cgroup_exec.resource.RLIMIT_CPU] == (10, 11)
    assert observed[cgroup_exec.resource.RLIMIT_AS] == (256 * 1024 * 1024, 256 * 1024 * 1024)
    assert observed[cgroup_exec.resource.RLIMIT_FSIZE] == (8 * 1024 * 1024, 8 * 1024 * 1024)
    assert observed[cgroup_exec.resource.RLIMIT_CORE] == (0, 0)
    assert observed[cgroup_exec.resource.RLIMIT_NOFILE] == (64, 64)


def test_apply_resource_limits_blocks_when_effective_readback_differs(monkeypatch):
    from sandbox import cgroup_exec

    monkeypatch.setattr(cgroup_exec.resource, "setrlimit", lambda *_args: None)
    monkeypatch.setattr(
        cgroup_exec.resource,
        "getrlimit",
        lambda resource_id: (1, 2) if resource_id == cgroup_exec.resource.RLIMIT_NOFILE else (
            10, 11
        ) if resource_id == cgroup_exec.resource.RLIMIT_CPU else (
            256 * 1024 * 1024, 256 * 1024 * 1024
        ) if resource_id == cgroup_exec.resource.RLIMIT_AS else (
            8 * 1024 * 1024, 8 * 1024 * 1024
        ) if resource_id == cgroup_exec.resource.RLIMIT_FSIZE else (0, 0),
    )
    with pytest.raises(RuntimeError, match="RLIMIT_NOFILE read-back mismatch"):
        cgroup_exec.apply_resource_limits(10, 256 * 1024 * 1024, 8 * 1024 * 1024)


def test_worker_filter_is_supervisor_compiled_and_sealed():
    fd, digest, installed = build_worker_filter_fd()
    try:
        raw = os.pread(fd, 32768, 0)
        assert raw
        assert len(raw) % 8 == 0
        assert hashlib.sha256(raw).hexdigest() == digest
        seals = fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034))
        required = (
            getattr(fcntl, "F_SEAL_SEAL", 0x0001)
            | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
            | getattr(fcntl, "F_SEAL_GROW", 0x0004)
            | getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        )
        assert seals & required == required
        assert set(WORKER_ALLOW_SYSCALLS) <= set(installed)
        assert REQUIRED_WORKER_ALLOW_SYSCALLS <= set(installed)
        assert REQUIRED_WORKER_DENY_SYSCALLS.isdisjoint(installed)
        assert {"io_uring_setup", "io_uring_enter", "io_uring_register"}.isdisjoint(installed)
        assert WORKER_DEFAULT_ACTION == SCMP_ACT_ERRNO
    finally:
        os.close(fd)



def test_worker_allowlist_builder_fails_closed_on_unresolved_syscall_name():
    class FakeLibseccomp:
        def seccomp_syscall_resolve_name(self, name):
            return 0 if name == b"read" else -1

        @staticmethod
        def seccomp_rule_add(_context, _action, _number, _argument_count):
            return 0

    with pytest.raises(SeccompUnavailable, match="cannot be resolved"):
        _add_allow_rules(
            FakeLibseccomp(),
            1,
            ("read", "frontier_nonexistent_syscall"),
        )



def test_f_seal_write_alone_does_not_prevent_truncation():
    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2)
    fd = os.memfd_create("frontier-weak-seal-control", flags)
    try:
        os.write(fd, b"policy")
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), fcntl.F_SEAL_WRITE)
        os.ftruncate(fd, 0)
        assert os.fstat(fd).st_size == 0
    finally:
        os.close(fd)


def test_complete_memfd_seals_block_truncation_and_are_read_back():
    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2)
    fd = os.memfd_create("frontier-complete-seal-control", flags)
    try:
        os.write(fd, b"policy")
        actual = apply_and_verify_memfd_seals(fd)
        required = (
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SEAL
        )
        assert actual & required == required
        with pytest.raises(OSError):
            os.ftruncate(fd, 0)
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required == required
    finally:
        os.close(fd)


def test_memfd_without_allow_sealing_fails_closed():
    fd = os.memfd_create("frontier-no-sealing-control", getattr(os, "MFD_CLOEXEC", 0))
    try:
        os.write(fd, b"policy")
        with pytest.raises(SeccompUnavailable, match="cannot apply/read required memfd seals"):
            apply_and_verify_memfd_seals(fd)
    finally:
        os.close(fd)


def test_verified_bpf_resets_read_offset_and_checks_expected_digest_and_size():
    fd, digest, _installed = build_worker_filter_fd()
    try:
        size = os.fstat(fd).st_size
        os.lseek(fd, 0, os.SEEK_END)
        assert os.lseek(fd, 0, os.SEEK_CUR) == size
        actual_digest, actual_size = verify_sealed_bpf_fd(
            fd, expected_sha256=digest, expected_size=size
        )
        assert actual_digest == digest
        assert actual_size == size
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
        with pytest.raises(SeccompUnavailable, match="size mismatch"):
            verify_sealed_bpf_fd(fd, expected_sha256=digest, expected_size=size + 8)
        with pytest.raises(SeccompUnavailable, match="SHA-256"):
            verify_sealed_bpf_fd(fd, expected_sha256="0" * 64, expected_size=size)
    finally:
        os.close(fd)


def test_trusted_helper_rewinds_bpf_fd_from_eof_after_full_verification():
    from sandbox.cgroup_exec import _verify_worker_seccomp_fd

    fd, digest, _installed = build_worker_filter_fd()
    try:
        size = os.fstat(fd).st_size
        assert os.lseek(fd, 0, os.SEEK_END) == size
        _verify_worker_seccomp_fd(fd, digest, size)
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
        with pytest.raises(RuntimeError, match="digest/length verification failed"):
            _verify_worker_seccomp_fd(fd, "0" * 64, size)
    finally:
        os.close(fd)


def test_worker_workspace_does_not_contain_seccomp_policy_source(tmp_path):
    class Store:
        def get(self, kind, artifact_id):
            assert kind == "worker-source"
            return {"source": "result = FRONTIER_INPUT"}
        def get_bytes(self, kind, artifact_id):
            assert kind == "worker-input"
            return b"{}"

    backend = SandboxExecutionBackend(
        artifact_store=Store(),
        workspace_root=tmp_path,
    )
    workspace = backend._prepare_workspace("src-id", "input-id", "run-test")
    try:
        assert not (workspace / "_frontier_bootstrap.py").exists()
        assert not (workspace / "seccomp_policy.py").exists()
        assert not (workspace / "worker.py").exists()
        assert not (workspace / "input.json").exists()
    finally:
        backend._remove_readonly_workspace(workspace)


def test_bwrap_mounts_worker_filter_from_reserved_fd_read_only(tmp_path):
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend.bwrap = "/usr/bin/bwrap"
    backend.limits = SandboxLimits()
    command = backend._bwrap_command(
        tmp_path,
        seccomp_fd=10,
        status_fd=11,
        mount_worker_seccomp_bpf=True,
        worker_seccomp_fd=17,
        worker_seccomp_sha256="a" * 64,
        worker_seccomp_size=128,
        worker_bootstrap_fd=19,
        worker_bootstrap_sha256="b" * 64,
        worker_bootstrap_size=4096,
        worker_payload_sha256="c" * 64,
        worker_payload_size=1234,
    )
    data_indices = [i for i, token in enumerate(command) if token == "--ro-bind-data"]
    assert len(data_indices) == 2
    assert command[data_indices[0] - 2:data_indices[0]] == ["--perms", "0444"]
    assert command[data_indices[0] + 1:data_indices[0] + 3] == [
        "17", "/run/frontier/worker-seccomp.bpf"
    ]
    assert command[data_indices[1] - 2:data_indices[1]] == ["--perms", "0444"]
    assert command[data_indices[1] + 1:data_indices[1] + 3] == [
        "19", "/run/frontier/worker_bootstrap.py"
    ]
    assert "/run/frontier/worker_bootstrap.py" in command
    separator_index = command.index("--")
    python_index = command.index("/usr/bin/python3", separator_index)
    assert command[python_index + 1:python_index + 5] == [
        "-I",
        "-S",
        "-B",
        "/run/frontier/worker_bootstrap.py",
    ]
    assert "--preserve-fds" not in command
    assert command[-5:] == [
        "/workspace/worker.py",
        "c" * 64,
        "1234",
        "a" * 64,
        "128",
    ]



def _bwrap_test_prefix(bwrap: str) -> list[str]:
    """Enter the loaded setup profile before invoking Bubblewrap in CI."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return [bwrap]
    aa_exec = shutil.which("aa-exec")
    if not aa_exec:
        pytest.fail("aa-exec is required for profiled Bubblewrap CI tests")
    try:
        profile_result = subprocess.run(
            ["sudo", "-n", "cat", "/sys/kernel/security/apparmor/profiles"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except OSError as exc:
        pytest.fail(f"cannot invoke read-only host AppArmor observer: {exc}")
    if profile_result.returncode != 0:
        pytest.fail(
            "read-only host AppArmor observer failed: "
            + profile_result.stderr + profile_result.stdout
        )
    profile_text = profile_result.stdout
    modes = {}
    for line in profile_text.splitlines():
        fields = line.rsplit(" ", 1)
        if len(fields) == 2 and fields[1].startswith("(") and fields[1].endswith(")"):
            modes[fields[0]] = fields[1][1:-1]
    if modes.get("frontier-ci-bwrap") != "enforce":
        pytest.fail("frontier-ci-bwrap setup profile is not loaded in enforce mode")
    # setup-python exports LD_LIBRARY_PATH for its own interpreter. Do not let
    # that override system libapparmor dependencies in the aa-exec process.
    return ["/usr/bin/env", "-u", "LD_LIBRARY_PATH", aa_exec, "-p", "frontier-ci-bwrap", "--", bwrap]


def test_bwrap_readonly_memfd_bind_is_readable_but_not_writable():
    bwrap = shutil.which("bwrap")
    if not bwrap:
        pytest.skip("Bubblewrap is not installed")
    bwrap_prefix = _bwrap_test_prefix(bwrap)
    namespace_probe = subprocess.run(
        [
            *bwrap_prefix,
            "--unshare-user",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--",
            "/usr/bin/id", "-u",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if namespace_probe.returncode != 0 and any(
        marker in (namespace_probe.stderr + namespace_probe.stdout).lower()
        for marker in ("operation not permitted", "permission denied", "creating new namespace")
    ):
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail(
                "profiled Bubblewrap namespace probe was blocked: "
                + namespace_probe.stderr + namespace_probe.stdout
            )
        pytest.skip("runner policy blocks unprivileged Bubblewrap user namespaces")
    assert namespace_probe.returncode == 0, namespace_probe.stderr + namespace_probe.stdout
    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2)
    fd = os.memfd_create("frontier-readonly-bind-probe", flags)
    payload = b"FRONTIER_SEALED_BPF_BIND_PROBE"
    try:
        os.write(fd, payload)
        os.lseek(fd, 0, os.SEEK_SET)
        seals = (
            getattr(fcntl, "F_SEAL_SEAL", 0x0001)
            | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
            | getattr(fcntl, "F_SEAL_GROW", 0x0004)
            | getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        )
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), seals)
        worker_code = """
import errno, pathlib, sys
path = pathlib.Path("/run/frontier/worker-seccomp.bpf")
assert path.read_bytes() == b"FRONTIER_SEALED_BPF_BIND_PROBE"
try:
    path.write_bytes(b"mutate")
except OSError as exc:
    assert exc.errno in (errno.EROFS, errno.EPERM)
else:
    raise SystemExit("read-only bind unexpectedly writable")
print("BWRAP_READONLY_MEMFD_BIND_PASS")
"""
        launcher = """
import json, os, sys
fd = int(sys.argv[1])
bwrap_prefix = json.loads(sys.argv[2])
args = [
    *bwrap_prefix,
    "--unshare-user",
    "--uid", "65534",
    "--gid", "65534",
    "--unshare-pid",
    "--ro-bind", "/usr", "/usr",
    "--ro-bind", "/lib", "/lib",
    "--ro-bind", "/lib64", "/lib64",
    "--dir", "/etc",
    "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
    "--proc", "/proc",
    "--dir", "/run",
    "--dir", "/run/frontier",
    "--perms", "0444",
    "--ro-bind-data", str(fd), "/run/frontier/worker-seccomp.bpf",
    "--",
    "/usr/bin/python3", "-I", "-S", "-B", "-c", sys.argv[3],
]
os.execvp(args[0], args)
"""
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", launcher, str(fd), json.dumps(bwrap_prefix), worker_code],
            pass_fds=(fd,),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr + result.stdout
        assert "BWRAP_READONLY_MEMFD_BIND_PASS" in result.stdout
    finally:
        os.close(fd)


def test_root_owned_bootstrap_is_digest_pinned_and_not_workspace_material(tmp_path):
    bootstrap = Path("/usr/libexec/frontier/worker_bootstrap.py")
    if not bootstrap.exists():
        pytest.skip("CI trusted worker bootstrap installation is not present")
    fd, digest, size = SandboxExecutionBackend._open_verified_root_owned_file(
        bootstrap,
        label="test worker bootstrap",
    )
    try:
        st = os.fstat(fd)
        assert st.st_uid == 0
        assert st.st_mode & 0o022 == 0
        assert len(digest) == 64
        assert size == st.st_size
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
    finally:
        os.close(fd)


def test_bwrap_bootstrap_installs_filter_before_first_payload_instruction(tmp_path):
    bwrap = shutil.which("bwrap")
    bootstrap_path = Path("/usr/libexec/frontier/worker_bootstrap.py")
    if not bwrap or not bootstrap_path.exists():
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail("Bubblewrap or root-owned worker bootstrap is unavailable in CI")
        pytest.skip("Bubblewrap or root-owned worker bootstrap is unavailable")
    bwrap_prefix = _bwrap_test_prefix(bwrap)
    namespace_probe = subprocess.run(
        [
            *bwrap_prefix,
            "--unshare-user",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--",
            "/usr/bin/id", "-u",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if namespace_probe.returncode != 0 and any(
        marker in (namespace_probe.stderr + namespace_probe.stdout).lower()
        for marker in ("operation not permitted", "permission denied", "creating new namespace")
    ):
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail(
                "profiled Bubblewrap namespace probe was blocked: "
                + namespace_probe.stderr + namespace_probe.stdout
            )
        pytest.skip("runner policy blocks unprivileged Bubblewrap user namespaces")
    assert namespace_probe.returncode == 0, namespace_probe.stderr + namespace_probe.stdout

    class Store:
        def get(self, kind, artifact_id):
            assert kind == "worker-source"
            return {
                "source": (
                    "import os\n"
                    "from pathlib import Path\n"
                    "mountinfo = Path('/proc/self/mountinfo').read_text(encoding='ascii')\n"
                    "if any(' - cgroup2 ' in line for line in mountinfo.splitlines()):\n"
                    "    raise SystemExit('host cgroup2 control filesystem is mounted in worker')\n"
                    "for target in ('/sys/fs/cgroup/cgroup.procs', '/sys/fs/cgroup/cgroup.kill', '/proc/1/root/sys/fs/cgroup/cgroup.procs'):\n"
                    "    try:\n"
                    "        fd = os.open(target, os.O_WRONLY)\n"
                    "    except OSError:\n"
                    "        pass\n"
                    "    else:\n"
                    "        os.close(fd)\n"
                    "        raise SystemExit('worker opened host cgroup control: ' + target)\n"
                    "print('CGROUP_CONTROL_PLANE_UNREACHABLE')\n"
                    "try:\n"
                    "    os.fork()\n"
                    "except PermissionError:\n"
                    "    print('FIRST_PAYLOAD_FORK_BLOCKED')\n"
                    "else:\n"
                    "    raise SystemExit('first payload instruction escaped seccomp')\n"
                )
            }

        def get_bytes(self, kind, artifact_id):
            assert kind == "worker-input"
            return b"{}"

    backend = SandboxExecutionBackend(
        artifact_store=Store(),
        workspace_root=tmp_path,
    )
    workspace = backend._prepare_workspace("source", "input", "rt40-first-instruction")
    worker_fd, worker_digest, _rules = build_worker_filter_fd()
    worker_size = os.fstat(worker_fd).st_size
    bootstrap_fd, bootstrap_digest, bootstrap_size = (
        backend._open_verified_root_owned_file(
            bootstrap_path,
            label="RT-40 trusted bootstrap",
        )
    )
    try:
        verify_sealed_bpf_fd(
            worker_fd,
            expected_sha256=worker_digest,
            expected_size=worker_size,
        )
        args = [
            *bwrap_prefix,
            "--die-with-parent",
            "--unshare-user",
            "--uid", "65534",
            "--gid", "65534",
            "--unshare-pid",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--dir", "/etc",
            "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--dir", "/workspace",
            "--ro-bind", str(workspace), "/workspace",
            "--dir", "/run",
            "--dir", "/run/frontier",
            "--perms", "0444",
            "--ro-bind-data", str(worker_fd), "/run/frontier/worker-seccomp.bpf",
            "--perms", "0444",
            "--ro-bind-data", str(bootstrap_fd), "/run/frontier/worker_bootstrap.py",
            "--chdir", "/workspace",
            "--",
            "/usr/bin/python3",
            "-I", "-S", "-B",
            "/run/frontier/worker_bootstrap.py",
            "/workspace/worker.py",
            hashlib.sha256(
                struct.pack(">II", len(Store().get("worker-source", "source")["source"].encode()), 2)
                + Store().get("worker-source", "source")["source"].encode()
                + b"{}"
            ).hexdigest(),
            str(8 + len(Store().get("worker-source", "source")["source"].encode()) + 2),
            worker_digest,
            str(worker_size),
        ]
        source_bytes = Store().get("worker-source", "source")["source"].encode()
        payload_frame = struct.pack(">II", len(source_bytes), 2) + source_bytes + b"{}"
        process = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(worker_fd, bootstrap_fd),
        )
        try:
            assert process.stdout is not None
            ready = process.stdout.readline()
            assert ready == b"FRONTIER_WORKER_WAITING_V1\n", ready
            assert process.poll() is None, "worker exited before supervisor released payload"
            readable, _, _ = select.select([process.stdout], [], [], 0.2)
            assert not readable, "worker emitted output before supervisor released payload"
            assert process.poll() is None, "worker did not remain blocked on the payload-only pipe"
            stdout_tail, stderr = process.communicate(payload_frame, timeout=15)
            stdout = stdout_tail.decode("utf-8", "replace")
            stderr_text = stderr.decode("utf-8", "replace")
            assert process.returncode == 0, stderr_text + stdout
            assert "CGROUP_CONTROL_PLANE_UNREACHABLE" in stdout
            assert "FIRST_PAYLOAD_FORK_BLOCKED" in stdout
        finally:
            if process.poll() is None:
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except PermissionError:
                        pass
                    process.wait(timeout=3)
    finally:
        os.close(worker_fd)
        os.close(bootstrap_fd)
        backend._remove_readonly_workspace(workspace)


def test_worker_bootstrap_installs_bpf_and_denies_fork_and_exec(tmp_path):
    fd, digest, _installed = build_worker_filter_fd()
    try:
        repo_root = Path(__file__).resolve().parents[1]
        size = os.fstat(fd).st_size
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
from sandbox.worker_bootstrap import _install_worker_filter_from_fd
_install_worker_filter_from_fd(
    int(sys.argv[2]),
    expected_sha256=sys.argv[3],
    expected_size=int(sys.argv[4]),
)
try:
    os.fork()
except PermissionError:
    print("FORK_DENIED")
else:
    raise SystemExit("fork unexpectedly succeeded")
try:
    os.execve("/usr/bin/true", ["/usr/bin/true"], {})
except PermissionError:
    print("EXEC_DENIED")
else:
    raise SystemExit("execve unexpectedly succeeded")
"""
        result = subprocess.run(
            [
                sys.executable, "-I", "-S", "-B", "-c", code,
                str(repo_root), str(fd), digest, str(size),
            ],
            pass_fds=(fd,),
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert "FORK_DENIED" in result.stdout
        assert "EXEC_DENIED" in result.stdout
    finally:
        os.close(fd)

def test_reserve_worker_filter_fd_does_not_overwrite_occupied_fd_three():
    saved_fd3 = None
    saved_fd3_inheritable = False
    try:
        saved_fd3 = os.dup(3)
        saved_fd3_inheritable = os.get_inheritable(3)
    except OSError:
        saved_fd3 = None

    blocker_source = os.open("/dev/null", os.O_RDONLY)
    if blocker_source != 3:
        os.dup2(blocker_source, 3, inheritable=False)
        os.close(blocker_source)
    blocker_fd = 3
    blocker_identity = os.fstat(blocker_fd)

    worker_fd = os.memfd_create(
        "frontier-worker-fd-test",
        getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2),
    )
    bwrap_fd = os.memfd_create(
        "frontier-bwrap-fd-test",
        getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 2),
    )
    reserved_fd = None
    try:
        os.write(worker_fd, b"worker")
        os.write(bwrap_fd, b"bwrap")
        worker_identity = os.fstat(worker_fd)
        bwrap_identity = os.fstat(bwrap_fd)
        reserved_fd, retained_bwrap_fd = SandboxExecutionBackend._reserve_worker_seccomp_fd(
            worker_fd, bwrap_fd
        )
        assert reserved_fd >= 4
        assert reserved_fd != blocker_fd
        assert reserved_fd != retained_bwrap_fd
        assert retained_bwrap_fd == bwrap_fd
        assert os.get_inheritable(reserved_fd) is False
        assert (os.fstat(blocker_fd).st_dev, os.fstat(blocker_fd).st_ino) == (
            blocker_identity.st_dev, blocker_identity.st_ino
        )
        assert (os.fstat(reserved_fd).st_dev, os.fstat(reserved_fd).st_ino) == (
            worker_identity.st_dev, worker_identity.st_ino
        )
        assert (os.fstat(retained_bwrap_fd).st_dev, os.fstat(retained_bwrap_fd).st_ino) == (
            bwrap_identity.st_dev, bwrap_identity.st_ino
        )
        with pytest.raises(OSError):
            os.fstat(worker_fd)
    finally:
        for fd in (reserved_fd, worker_fd, bwrap_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            os.close(blocker_fd)
        except OSError:
            pass
        if saved_fd3 is not None:
            os.dup2(saved_fd3, 3, inheritable=saved_fd3_inheritable)
            os.close(saved_fd3)


def test_cgroup_helper_accepts_dynamic_pinned_bpf_and_bootstrap_fds(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from sandbox import cgroup_exec

    cgroup = tmp_path / "run-envelope"
    cgroup.mkdir()
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    bpf_raw = b"12345678"
    bootstrap_raw = b"trusted bootstrap"
    bpf_digest = hashlib.sha256(bpf_raw).hexdigest()
    bootstrap_digest = hashlib.sha256(bootstrap_raw).hexdigest()
    fake_stat = lambda size: SimpleNamespace(
        st_mode=stat.S_IFREG | 0o444,
        st_uid=0,
        st_size=size,
        st_dev=11,
        st_ino=22 + size,
        st_mtime_ns=33,
        st_ctime_ns=44,
    )
    calls = []
    monkeypatch.setattr(cgroup_exec, "apply_resource_limits", lambda *args: None)
    monkeypatch.setattr(
        cgroup_exec.os,
        "fstat",
        lambda fd: fake_stat(len(bpf_raw) if fd == 7 else len(bootstrap_raw)),
    )
    monkeypatch.setattr(
        cgroup_exec.os,
        "pread",
        lambda fd, size, offset: bpf_raw if fd == 7 else bootstrap_raw,
    )
    monkeypatch.setattr(cgroup_exec.os, "lseek", lambda *args: 0)
    monkeypatch.setattr(cgroup_exec.os, "set_inheritable", lambda *args: None)
    required_seals = (
        getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
        | getattr(fcntl, "F_SEAL_GROW", 0x0004)
        | getattr(fcntl, "F_SEAL_SEAL", 0x0001)
    )
    monkeypatch.setattr(cgroup_exec.fcntl, "fcntl", lambda *args: required_seals)
    monkeypatch.setattr(
        cgroup_exec,
        "_verified_fd_exec",
        lambda *args: calls.append(args),
    )
    monkeypatch.setattr(
        cgroup_exec.sys,
        "argv",
        [
            "cgroup_exec.py",
            str(cgroup),
            "--",
            "2",
            "536870912",
            "1048576",
            "--exec-fd",
            "9",
            "a" * 64,
            "1",
            "2",
            "--worker-seccomp-fd",
            "7",
            bpf_digest,
            str(len(bpf_raw)),
            "--worker-bootstrap-fd",
            "11",
            bootstrap_digest,
            str(len(bootstrap_raw)),
            "/usr/bin/bwrap",
        ],
    )
    assert cgroup_exec.main() == 125
    assert len(calls) == 1
    assert calls[0][0] == 9
    assert calls[0][1] == ["/usr/bin/bwrap"]

    calls.clear()
    monkeypatch.setattr(
        cgroup_exec.sys,
        "argv",
        [
            "cgroup_exec.py",
            str(cgroup),
            "--",
            "2",
            "536870912",
            "1048576",
            "--exec-fd",
            "9",
            "a" * 64,
            "1",
            "2",
            "--worker-seccomp-fd",
            "7",
            bpf_digest,
            str(len(bpf_raw)),
            "--worker-bootstrap-fd",
            "7",
            bootstrap_digest,
            str(len(bootstrap_raw)),
            "/usr/bin/bwrap",
        ],
    )
    assert cgroup_exec.main() == 125
    assert calls == []


def test_isolated_startup_flags_prevent_pth_execution_and_bytecode(tmp_path):
    site_packages = Path(site.getsitepackages()[0])
    pth = site_packages / f"frontier_rt33_{uuid.uuid4().hex}.pth"
    marker = tmp_path / "pth-executed"
    pth.write_text(
        "import pathlib; pathlib.Path(" + repr(str(marker)) + ").write_text('executed')\n",
        encoding="utf-8",
    )
    try:
        subprocess.run([sys.executable, "-I", "-c", "pass"], check=True, timeout=10)
        assert marker.exists(), "control failed: -I should still process site .pth files"
        marker.unlink()
        subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", "pass"],
            check=True,
            timeout=10,
        )
        assert not marker.exists(), "-I -S -B must not execute .pth startup hooks"
    finally:
        pth.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)

def test_worker_lockdown_denies_executable_memory_transitions_at_runtime():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import ctypes
import errno
import os
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.seccomp_policy import install_worker_lockdown

seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
pkey_mprotect_nr = seccomp.seccomp_syscall_resolve_name(b"pkey_mprotect")
if pkey_mprotect_nr < 0:
    raise SystemExit("pkey_mprotect cannot be resolved on this native ABI")

# Prepare a valid shared-memory object before installing the filter. Mark it
# IPC_RMID while attached: the kernel frees it automatically when this process
# exits, so the post-filter SHM_EXEC probe creates no persistent IPC object.
libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
libc.shmget.restype = ctypes.c_int
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.shmat.restype = ctypes.c_void_p
libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
libc.shmctl.restype = ctypes.c_int
shmid = libc.shmget(0, 4096, 0o1000 | 0o600)  # IPC_PRIVATE, IPC_CREAT | 0600
if shmid < 0:
    raise OSError(ctypes.get_errno(), "shmget positive-control setup failed")
initial_shm = libc.shmat(shmid, None, 0)
if initial_shm == ctypes.c_void_p(-1).value:
    libc.shmctl(shmid, 0, None)  # IPC_RMID cleanup
    raise OSError(ctypes.get_errno(), "shmat positive-control setup failed")
if libc.shmctl(shmid, 0, None) != 0:  # IPC_RMID; release occurs at process exit
    raise OSError(ctypes.get_errno(), "shmctl IPC_RMID setup failed")

installed = set(install_worker_lockdown())
required = {"mmap:NONEXEC_ONLY", "mprotect:NONEXEC_ONLY", "pkey_mprotect:NONEXEC_ONLY"}
if not required.issubset(installed):
    raise SystemExit(f"W^X seccomp rules missing: {sorted(required - installed)}")
libc.mmap.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, ctypes.c_long,
]
libc.mmap.restype = ctypes.c_void_p
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.restype = ctypes.c_int
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.munmap.restype = ctypes.c_int

PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
MAP_PRIVATE, MAP_ANONYMOUS = 2, 0x20
MAP_FAILED = ctypes.c_void_p(-1).value

# Positive control: non-executable writable memory remains available.
rw = libc.mmap(None, 4096, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
if rw == MAP_FAILED:
    raise OSError(ctypes.get_errno(), "non-executable mmap positive control failed")

try:
    ctypes.set_errno(0)
    rx = libc.mmap(None, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    observed = ctypes.get_errno()
    if rx != MAP_FAILED or observed != errno.EPERM:
        raise SystemExit(f"RWX mmap not denied: ptr={rx!r} errno={observed}")

    ctypes.set_errno(0)
    result = libc.mprotect(rw, 4096, PROT_READ | PROT_EXEC)
    observed = ctypes.get_errno()
    if result != -1 or observed != errno.EPERM:
        raise SystemExit(f"mprotect(PROT_EXEC) not denied: rc={result} errno={observed}")

    # pkey_mprotect is a separate syscall entry point; use libseccomp's
    # architecture-aware resolver instead of hard-coded syscall numbers.
    ctypes.set_errno(0)
    result = libc.syscall(pkey_mprotect_nr, rw, 4096, PROT_READ | PROT_EXEC, 0)
    observed = ctypes.get_errno()
    if result != -1 or observed != errno.EPERM:
        raise SystemExit(
            f"pkey_mprotect(PROT_EXEC) not denied: rc={result} errno={observed}"
        )

    # SHM_EXEC requires shmat, which is intentionally absent from the allowlist.
    ctypes.set_errno(0)
    exec_shm = libc.shmat(shmid, None, 0o100000)  # SHM_EXEC
    observed = ctypes.get_errno()
    if exec_shm != ctypes.c_void_p(-1).value or observed != errno.EPERM:
        raise SystemExit(
            f"shmat(SHM_EXEC) not denied: ptr={exec_shm!r} errno={observed}"
        )
finally:
    libc.munmap(rw, 4096)

print("WORKER_EXECUTABLE_MEMORY=DENIED")
print("WORKER_PKEY_MPROTECT=DENIED")
print("WORKER_SHMAT_SHM_EXEC=DENIED")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "WORKER_EXECUTABLE_MEMORY=DENIED" in result.stdout
    assert "WORKER_PKEY_MPROTECT=DENIED" in result.stdout
    assert "WORKER_SHMAT_SHM_EXEC=DENIED" in result.stdout



def test_wx_negative_control_detects_mutated_unconditional_mprotect_allow():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import ctypes
import errno
import os
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.seccomp_policy import (
    SCMP_ACT_ALLOW, SCMP_ACT_ERRNO, WORKER_ALLOW_SYSCALLS,
)

seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
seccomp.seccomp_init.restype = ctypes.c_void_p
seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
seccomp.seccomp_release.restype = None
seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
seccomp.seccomp_rule_add.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint
]
seccomp.seccomp_rule_add.restype = ctypes.c_int
seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
seccomp.seccomp_load.restype = ctypes.c_int

libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [
    ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong
]
libc.prctl.restype = ctypes.c_int
libc.mmap.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, ctypes.c_long,
]
libc.mmap.restype = ctypes.c_void_p
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.restype = ctypes.c_int

# Allocate RW memory before installing the intentionally weakened filter.
PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
MAP_PRIVATE, MAP_ANONYMOUS = 2, 0x20
MAP_FAILED = ctypes.c_void_p(-1).value
region = libc.mmap(None, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
if region == MAP_FAILED:
    raise OSError(ctypes.get_errno(), "mutant RW mapping setup failed")

context = seccomp.seccomp_init(SCMP_ACT_ERRNO)
if not context:
    raise SystemExit("mutant seccomp_init failed")
try:
    for name in tuple(WORKER_ALLOW_SYSCALLS) + ("mmap", "mprotect"):
        number = seccomp.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            raise SystemExit(f"mutant could not resolve {name}")
        result = seccomp.seccomp_rule_add(context, SCMP_ACT_ALLOW, number, 0)
        if result != 0:
            raise SystemExit(f"mutant could not add {name}: {result}")
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "mutant NNP setup failed")
    if seccomp.seccomp_load(context) != 0:
        raise OSError(ctypes.get_errno(), "mutant seccomp_load failed")
finally:
    seccomp.seccomp_release(context)

# Deliberate mutation: mprotect is allowed without a PROT_EXEC argument guard.
ctypes.set_errno(0)
result = libc.mprotect(region, 4096, PROT_READ | PROT_EXEC)
observed = ctypes.get_errno()
if result != 0:
    raise SystemExit(
        f"negative control did not expose weakened W^X policy: rc={result} errno={observed}"
    )
os.write(1, b"MUTANT_WX_BYPASS=DETECTED\n")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "MUTANT_WX_BYPASS=DETECTED" in result.stdout



def test_worker_lockdown_denies_io_uring_and_kernel_escape_syscalls_at_runtime():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import ctypes
import errno
import os
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.seccomp_policy import install_worker_lockdown
installed = set(install_worker_lockdown())
required = {
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    "pidfd_open", "pidfd_getfd", "pidfd_send_signal", "prctl",
    "ptrace", "process_vm_readv", "process_vm_writev",
    "unshare", "setns",
    "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount",
    "mount_setattr", "fspick",
    "bpf", "open_by_handle_at", "kexec_load", "kexec_file_load",
    "execve", "execveat", "clone", "clone3", "personality", "shmat",
    # ioctl is intentionally not in the syscall allowlist; only two commands
    # are allowed by an argument filter.
    "ioctl",
}
if required.intersection(installed):
    raise SystemExit(f"forbidden syscall leaked into worker allowlist: {sorted(required & installed)}")
seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long] * 7
libc.syscall.restype = ctypes.c_long

# Named syscall resolution is ABI-aware. getpid is in this worker allowlist
# and must remain a successful positive control (x86-64 number 39 only on
# that ABI; never hard-code that number for other architectures).
getpid_nr = seccomp.seccomp_syscall_resolve_name(b"getpid")
if getpid_nr < 0:
    raise SystemExit("libseccomp cannot resolve getpid positive control")
ctypes.set_errno(0)
observed_pid = libc.syscall(getpid_nr, 0, 0, 0, 0, 0, 0)
if observed_pid <= 0 or observed_pid != os.getpid():
    raise SystemExit(
        f"allowlisted getpid failed: result={observed_pid} errno={ctypes.get_errno()}"
    )
print("WORKER_GETPID_ALLOWLIST=PASS")

for name in sorted(required):
    number = seccomp.seccomp_syscall_resolve_name(name.encode("ascii"))
    if number < 0:
        raise SystemExit(f"libseccomp cannot resolve required syscall {name}")
    ctypes.set_errno(0)
    result = libc.syscall(number, 0, 0, 0, 0, 0, 0)
    observed_errno = ctypes.get_errno()
    if result != -1 or observed_errno != errno.EPERM:
        raise SystemExit(
            f"{name} was not blocked with EPERM: result={result} errno={observed_errno}"
        )
# An unlisted syscall must be rejected by the default action, not a named rule.
ioctl_nr = seccomp.seccomp_syscall_resolve_name(b"ioctl")
if ioctl_nr < 0:
    raise SystemExit("libseccomp cannot resolve ioctl negative control")
ctypes.set_errno(0)
ioctl_result = libc.syscall(ioctl_nr, -1, 0, 0, 0, 0, 0)
ioctl_errno = ctypes.get_errno()
if ioctl_result != -1 or ioctl_errno != errno.EPERM:
    raise SystemExit(
        f"unlisted ioctl did not hit default-deny: result={ioctl_result} errno={ioctl_errno}"
    )
# Exercise the exact allowed commands on a valid FD, then prove an
# ordinary ioctl command is denied at the seccomp argument filter.
test_fd = os.memfd_create("frontier-default-deny-control", os.MFD_CLOEXEC)
try:
    for command, label in ((0x5451, "FIOCLEX"), (0x5450, "FIONCLEX"), (0x5451, "FIOCLEX")):
        ctypes.set_errno(0)
        rc = libc.syscall(ioctl_nr, test_fd, command, 0, 0, 0, 0, 0)
        if rc != 0:
            raise SystemExit(
                f"{label} allowlisted ioctl failed: rc={rc} errno={ctypes.get_errno()}"
            )
    fionread_value = ctypes.c_int(0)
    ctypes.set_errno(0)
    rc = libc.syscall(ioctl_nr, test_fd, 0x541B, ctypes.addressof(fionread_value), 0, 0, 0, 0)
    observed = ctypes.get_errno()
    if rc != -1 or observed != errno.EPERM:
        raise SystemExit(f"FIONREAD must be denied: rc={rc} errno={observed}")
finally:
    os.close(test_fd)
print("WORKER_FD_CLOEXEC_ALLOWLIST=PASS")
print("WORKER_IOCTL_ARGUMENT_FILTER=PASS")
print("WORKER_KERNEL_ESCAPE_SYSCALLS=DENIED")
print("WORKER_DEFAULT_DENY=PASS")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "WORKER_FD_CLOEXEC_ALLOWLIST=PASS" in result.stdout
    assert "WORKER_IOCTL_ARGUMENT_FILTER=PASS" in result.stdout
    assert "WORKER_GETPID_ALLOWLIST=PASS" in result.stdout
    assert "WORKER_KERNEL_ESCAPE_SYSCALLS=DENIED" in result.stdout
    assert "WORKER_DEFAULT_DENY=PASS" in result.stdout


def test_worker_bootstrap_closes_all_non_stdio_descriptors(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import errno
import os
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.worker_bootstrap import _close_inherited_fds
fd = os.open("/dev/null", os.O_RDONLY)
assert fd > 2
os.fstat(fd)
closed = _close_inherited_fds()
try:
    os.fstat(fd)
except OSError as exc:
    assert exc.errno == errno.EBADF, exc
else:
    raise SystemExit("non-stdio descriptor survived worker handoff")
for standard_fd in (0, 1, 2):
    os.fstat(standard_fd)
print("WORKER_FD_CLEANUP=PASS")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "WORKER_FD_CLEANUP=PASS" in result.stdout


@pytest.mark.skipif(
    sys.platform != "linux" or os.uname().machine != "x86_64",
    reason="x32 ABI probe is specific to x86_64 Linux",
)
def test_worker_x32_abi_probe_is_rejected_by_filter_or_kernel():
    """A SIGSYS is an expected security outcome; isolate it from the main probes."""
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import ctypes
import errno
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.seccomp_policy import install_worker_lockdown

seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long] * 7
libc.syscall.restype = ctypes.c_long

install_worker_lockdown()
native_getpid = seccomp.seccomp_syscall_resolve_name(b"getpid")
if native_getpid < 0:
    raise SystemExit("cannot resolve native getpid")
x32_getpid = native_getpid | 0x40000000
ctypes.set_errno(0)
result = libc.syscall(x32_getpid, 0, 0, 0, 0, 0, 0)
observed = ctypes.get_errno()
if result == -1 and observed in (errno.EPERM, errno.ENOSYS):
    print("WORKER_X32_ABI=DENIED" if observed == errno.EPERM
          else "WORKER_X32_ABI=KERNEL_UNAVAILABLE")
    raise SystemExit(0)
raise SystemExit(
    f"x32 ABI unexpectedly returned: result={result} errno={observed}"
)
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    # Some libseccomp/kernel combinations use an architecture-dispatch
    # SECCOMP_RET_KILL_PROCESS guard, which surfaces as SIGSYS (31).
    assert result.returncode in (0, -signal.SIGSYS), result.stderr + result.stdout
    if result.returncode == 0:
        assert (
            "WORKER_X32_ABI=DENIED" in result.stdout
            or "WORKER_X32_ABI=KERNEL_UNAVAILABLE" in result.stdout
        )



def test_worker_lockdown_denies_inherited_io_uring_ring_fd():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import ctypes
import errno
import os
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.seccomp_policy import install_worker_lockdown
libseccomp = ctypes.CDLL("libseccomp.so.2")
libseccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
libseccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
setup_nr = libseccomp.seccomp_syscall_resolve_name(b"io_uring_setup")
enter_nr = libseccomp.seccomp_syscall_resolve_name(b"io_uring_enter")
if setup_nr < 0 or enter_nr < 0:
    raise SystemExit(77)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
params = ctypes.create_string_buffer(120)
ctypes.set_errno(0)
ring_fd = libc.syscall(setup_nr, 1, ctypes.byref(params))
if ring_fd < 0:
    err = ctypes.get_errno()
    if err in (errno.EPERM, errno.ENOSYS, errno.EOPNOTSUPP, errno.EACCES):
        print(f"IO_URING_SETUP_UNAVAILABLE=errno:{err}")
        raise SystemExit(77)
    raise OSError(err, "io_uring_setup failed unexpectedly before worker filter")
try:
    os.fstat(ring_fd)
    installed = set(install_worker_lockdown())
    if "io_uring_enter" in installed:
        raise SystemExit("io_uring_enter unexpectedly present in worker allowlist")
    ctypes.set_errno(0)
    result = libc.syscall(enter_nr, ring_fd, 0, 0, 0, 0, 0)
    observed_errno = ctypes.get_errno()
    if result != -1 or observed_errno != errno.EPERM:
        raise SystemExit(
            "inherited io_uring ring remained usable: "
            f"result={result} errno={observed_errno}"
        )
    print("IO_URING_INHERITED_FD_DENIED=PASS")
finally:
    os.close(ring_fd)
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if result.returncode == 77:
        pytest.skip(result.stdout.strip() or "host kernel/outer policy blocks io_uring_setup")
    assert result.returncode == 0, result.stderr + result.stdout
    assert "IO_URING_INHERITED_FD_DENIED=PASS" in result.stdout
