"""Full fixed-canary lifecycle integration through cgroup_exec + Bubblewrap.

This test is skipped unless strict host prerequisites are independently available.
It executes only repository-owned lifecycle_bootstrap.py/lifecycle_harness.py; no
user-provided worker source or command is accepted by this test.
"""
from __future__ import annotations

import json
import os
import selectors
import select
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from sandbox.execution_backend import LinuxOSEvidenceCollector, SandboxExecutionBackend
from sandbox.seccomp_policy import build_bwrap_filter_fd, build_worker_filter_fd
from sandbox.worker_process_identity import open_worker_pidfd


def _read_until_ready(
    proc: subprocess.Popen[bytes], status_fd: int, timeout: float = 10.0
) -> tuple[bytes | None, bytes, bytes, bytes]:
    assert proc.stdout is not None and proc.stderr is not None
    selector = selectors.DefaultSelector()
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)
    os.set_blocking(status_fd, False)
    selector.register(stdout_fd, selectors.EVENT_READ, "stdout")
    selector.register(stderr_fd, selectors.EVENT_READ, "stderr")
    selector.register(status_fd, selectors.EVENT_READ, "status")
    out = bytearray()
    err = bytearray()
    status = bytearray()
    ready = None
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline and ready is None:
            for key, _ in selector.select(timeout=0.05):
                try:
                    block = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not block:
                    selector.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    out.extend(block)
                    if b"\n" in out:
                        ready = bytes(out).split(b"\n", 1)[0]
                elif key.data == "stderr":
                    err.extend(block)
                else:
                    status.extend(block)
            if proc.poll() is not None and not selector.get_map():
                break
    finally:
        selector.close()
    return ready, bytes(out), bytes(err), bytes(status)


def _proc_status(pid: int) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            values[key] = value.strip()
    return values


def _proc_cgroup(pid: int) -> str:
    raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii", errors="replace")
    for line in raw.splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    raise RuntimeError(f"unified cgroup membership missing for host pid {pid}")


def _proc_id_map(pid: int, map_name: str) -> list[tuple[int, int, int]]:
    if map_name not in {"uid_map", "gid_map"}:
        raise ValueError(f"unsupported proc ID map: {map_name}")
    rows: list[tuple[int, int, int]] = []
    for line in Path(f"/proc/{pid}/{map_name}").read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) != 3:
            raise RuntimeError(f"malformed {map_name} row for pid {pid}: {line!r}")
        rows.append(tuple(int(value, 10) for value in fields))
    return rows


def _map_namespace_pid_to_host(cgroup_leaf: Path, namespace_pid: int) -> int:
    """Map the fixed harness's PID through NSpid, bounded by this run's cgroup."""
    proc_list = (cgroup_leaf / "cgroup.procs").read_text(encoding="ascii").split()
    matches: list[int] = []
    for raw_pid in proc_list:
        try:
            host_pid = int(raw_pid)
            status = _proc_status(host_pid)
            nspid = status.get("NSpid", "").split()
            if nspid and int(nspid[-1]) == namespace_pid:
                matches.append(host_pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
            continue
    if len(matches) != 1:
        raise RuntimeError(
            f"expected one host PID for namespace PID {namespace_pid}; found {matches} in {cgroup_leaf}"
        )
    return matches[0]


def test_full_sandbox_lifecycle_via_bubblewrap():
    backend = SandboxExecutionBackend(artifact_store=None)
    preflight = backend.preflight()
    if not preflight.strict_ready:
        pytest.skip("full strict prerequisites unavailable: " + "; ".join(preflight.blockers))

    run_id = "lifecycle-" + uuid.uuid4().hex
    cgroup_leaf: Path | None = None
    workspace: Path | None = None
    seccomp_fd: int | None = None
    worker_seccomp_fd: int | None = None
    worker_bootstrap_fd: int | None = None
    bwrap_fd: int | None = None
    helper_fd: int | None = None
    interpreter_fd: int | None = None
    status_r: int | None = None
    status_w: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    worker_pidfd: int | None = None
    termination_verified = False

    try:
        try:
            worker_seccomp_fd, worker_seccomp_hash, _worker_rules = build_worker_filter_fd()
            worker_seccomp_size = os.fstat(worker_seccomp_fd).st_size
            (
                worker_bootstrap_fd,
                worker_bootstrap_hash,
                worker_bootstrap_size,
            ) = backend._open_verified_root_owned_file(
                Path("/usr/libexec/frontier/worker_bootstrap.py"),
                label="trusted worker bootstrap for lifecycle integration test",
            )
        except Exception as exc:
            pytest.skip(f"trusted worker seccomp/bootstrap inputs are unavailable: {exc}")
        cgroup_leaf = backend.cgroup.create(run_id, backend.limits)
        workspace = backend._prepare_lifecycle_workspace(run_id)
        workspace_file_modes = {
            path.name: stat.S_IMODE(path.stat().st_mode)
            for path in workspace.iterdir()
            if path.is_file() and not path.is_symlink()
        }
        assert stat.S_IMODE(workspace.stat().st_mode) == 0o555
        assert workspace_file_modes and all(
            mode == 0o444 for mode in workspace_file_modes.values()
        ), workspace_file_modes
        print("WORKSPACE_PERMISSION_EVIDENCE=PASS", {
            "directory_mode": oct(stat.S_IMODE(workspace.stat().st_mode)),
            "file_modes": {name: oct(mode) for name, mode in workspace_file_modes.items()},
        }, flush=True)
        seccomp_fd, _digest, _rules = build_bwrap_filter_fd()
        status_r, status_w = os.pipe()
        os.set_blocking(status_r, False)
        os.set_inheritable(status_w, True)
        bwrap = backend._bwrap_command(
            workspace, seccomp_fd, status_w, lifecycle_canary=True,
            mount_worker_seccomp_bpf=True,
            worker_seccomp_fd=worker_seccomp_fd,
            worker_seccomp_sha256=worker_seccomp_hash,
            worker_seccomp_size=worker_seccomp_size,
            worker_bootstrap_fd=worker_bootstrap_fd,
            worker_bootstrap_sha256=worker_bootstrap_hash,
            worker_bootstrap_size=worker_bootstrap_size,
        )
        print(f"BWRAP_RUNTIME_ARGV={bwrap!r}", flush=True)
        helper_fd, helper_hash, _helper_size = backend._open_verified_root_owned_file(
            Path("/usr/libexec/frontier/cgroup_exec.py"),
            label="trusted cgroup helper for lifecycle integration test",
        )
        interpreter_path = Path("/usr/bin/python3").resolve(strict=True)
        interpreter_fd, interpreter_hash, _interpreter_size = backend._open_verified_root_owned_file(
            interpreter_path,
            label="pinned helper interpreter for lifecycle integration test",
            max_size=128 * 1024 * 1024,
        )
        interpreter_stat = os.fstat(interpreter_fd)
        bwrap_fd, fd_identity = backend._open_verified_bwrap_binary()
        print(f"BWRAP_EXEC_FD_IDENTITY={fd_identity!r}", flush=True)
        print(f"TRUSTED_HELPER_SHA256={helper_hash}", flush=True)
        print(f"RUNTIME_INTERPRETER_PIN={interpreter_hash}:{interpreter_stat.st_dev}:{interpreter_stat.st_ino}", flush=True)
        print(f"BWRAP_PASSED_FDS={(seccomp_fd, status_w, bwrap_fd, helper_fd)}", flush=True)
        command = [
            str(interpreter_path), "-I", "-S", "-B",
            f"/proc/self/fd/{helper_fd}", str(cgroup_leaf), "--",
            str(backend.limits.cpu_time_seconds), str(backend.limits.memory_max_bytes),
            str(backend.limits.file_size_max_bytes),
            "--runtime-interpreter-pin", interpreter_hash,
            str(interpreter_stat.st_dev), str(interpreter_stat.st_ino),
            "--exec-fd", str(bwrap_fd), fd_identity["actual_sha256"],
            str(fd_identity["st_dev"]), str(fd_identity["st_ino"]),
            "--worker-seccomp-fd", str(worker_seccomp_fd),
            worker_seccomp_hash, str(worker_seccomp_size),
            "--worker-bootstrap-fd", str(worker_bootstrap_fd),
            worker_bootstrap_hash, str(worker_bootstrap_size), *bwrap,
        ]
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(seccomp_fd, status_w, bwrap_fd, worker_seccomp_fd, worker_bootstrap_fd, helper_fd),
            close_fds=True,
            start_new_session=True,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C", "LANG": "C.UTF-8"},
        )
        os.close(status_w)
        status_w = None

        ready, stdout, stderr, status_bytes = _read_until_ready(proc, status_r)
        status_records = []
        for raw_line in status_bytes.splitlines():
            if not raw_line.strip():
                continue
            try:
                status_records.append(json.loads(raw_line.decode("utf-8", "strict")))
            except (UnicodeError, ValueError) as exc:
                raise AssertionError(f"malformed Bubblewrap JSON status line: {raw_line!r}") from exc
        print("BWRAP_STARTUP_STDOUT=" + repr(stdout), flush=True)
        print("BWRAP_STARTUP_STDERR=" + repr(stderr), flush=True)
        exit_records = [
            item for item in status_records
            if isinstance(item, dict) and type(item.get("exit-code")) is int
        ]
        assert not exit_records, (
            "Bubblewrap command exited before supervisor admission: "
            f"exit_records={exit_records!r}; stdout={stdout!r}; "
            f"stderr={stderr.decode('utf-8', 'replace')!r}; status={status_bytes!r}"
        )
        child_records = [
            item for item in status_records
            if isinstance(item, dict) and type(item.get("child-pid")) is int
        ]
        assert len(child_records) == 1, (
            f"expected one Bubblewrap child-pid status record, got {status_records!r}"
        )
        bwrap_child_pid = child_records[0]["child-pid"]
        # Diagnostic-only snapshot: preserve raw Bubblewrap status and the
        # authoritative cgroup membership before identity resolution. This
        # never changes the admission verdict or substitutes for pidfd checks.
        try:
            status_path = Path("/proc") / str(bwrap_child_pid)
            status_diag = {
                "status_pid": bwrap_child_pid,
                "exists": status_path.exists(),
                "stat": (status_path / "stat").read_text(encoding="ascii") if status_path.exists() else None,
                "status": (status_path / "status").read_text(encoding="ascii") if status_path.exists() else None,
                "cgroup": (status_path / "cgroup").read_text(encoding="ascii") if status_path.exists() else None,
            }
        except OSError as exc:
            status_diag = {"status_pid": bwrap_child_pid, "diagnostic_error": repr(exc)}
        try:
            cgroup_procs_diag = (cgroup_leaf / "cgroup.procs").read_text(encoding="ascii")
        except OSError as exc:
            cgroup_procs_diag = f"<error:{type(exc).__name__}:{exc}>"
        member_diag = []
        for raw_pid in cgroup_procs_diag.splitlines():
            if not raw_pid.isdecimal():
                continue
            member_path = Path("/proc") / raw_pid
            try:
                stat_line = (member_path / "stat").read_text(encoding="ascii")
                status_text = (member_path / "status").read_text(encoding="ascii")
                nspid_line = next((line for line in status_text.splitlines() if line.startswith("NSpid:")), "NSpid: missing")
                cgroup_line = (member_path / "cgroup").read_text(encoding="ascii").strip()
                member_diag.append({"pid": int(raw_pid), "stat": stat_line, "nspid": nspid_line, "cgroup": cgroup_line})
            except OSError as exc:
                member_diag.append({"pid": int(raw_pid), "error": f"{type(exc).__name__}:{exc}"})
        print("BWRAP_STATUS_RAW=" + repr(status_bytes), flush=True)
        print("BWRAP_STATUS_PID_SNAPSHOT=" + repr(status_diag), flush=True)
        print("BWRAP_CGROUP_PROCS_RAW=" + repr(cgroup_procs_diag), flush=True)
        print("BWRAP_CGROUP_MEMBER_SNAPSHOT=" + repr(member_diag), flush=True)
        worker_pidfd, worker_identity = open_worker_pidfd(bwrap_child_pid, cgroup_leaf)
        pidfd_poll = select.poll()
        pidfd_poll.register(worker_pidfd, select.POLLIN)
        assert not pidfd_poll.poll(0), (
            f"Bubblewrap command process exited before evidence collection: {worker_identity!r}"
        )
        print("BWRAP_WORKER_PIDFD_IDENTITY=PASS", worker_identity, flush=True)
        assert ready is not None and ready.startswith(b"HARNESS_READY: descendant_pid="), (
            "fixed lifecycle harness did not start; "
            f"stdout={stdout!r}; stderr={stderr.decode('utf-8', 'replace')!r}; status={status_bytes!r}"
        )
        runtime_line = next(
            (
                line[len(b"FRONTIER_RUNTIME_INTERPRETER="):]
                for line in stderr.splitlines()
                if line.startswith(b"FRONTIER_RUNTIME_INTERPRETER=")
            ),
            None,
        )
        assert runtime_line is not None, stderr.decode("utf-8", "replace")
        runtime_identity = json.loads(runtime_line.decode("utf-8", "strict"))
        assert runtime_identity["sha256"] == interpreter_hash, runtime_identity
        assert runtime_identity["st_dev"] == interpreter_stat.st_dev, runtime_identity
        assert runtime_identity["st_ino"] == interpreter_stat.st_ino, runtime_identity
        pinned_runtime_version = subprocess.run(
            [
                str(interpreter_path), "-I", "-S", "-B", "-c",
                "import sys; print(sys.version)",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C.UTF-8"},
        ).stdout.strip()
        assert runtime_identity["sys_version"] == pinned_runtime_version, runtime_identity
        print("RUNTIME_INTERPRETER_ATTESTATION=PASS", runtime_identity, flush=True)
        ready_fields = dict(
            field.split("=", 1)
            for field in ready.decode("ascii", "strict").split()[1:]
            if "=" in field
        )
        namespace_pid = int(ready_fields["descendant_pid"])
        assert ready_fields.get("uid") == "65534", ready_fields
        assert ready_fields.get("gid") == "65534", ready_fields
        assert ready_fields.get("uid_map", "").startswith("65534/"), ready_fields
        assert ready_fields.get("gid_map", "").startswith("65534/"), ready_fields
        assert int(ready_fields.get("cap_eff", "-1"), 16) == 0, ready_fields
        assert ready_fields.get("cgroup_mounts") == "0", ready_fields
        assert ready_fields.get("cgroup_control_path") == "absent", ready_fields
        assert ready_fields.get("cgroup_fd_count") == "0", ready_fields
        print(
            "WORKER_CGROUP_ISOLATION=PASS "
            f"mounts={ready_fields.get('cgroup_mounts')} "
            f"control_path={ready_fields.get('cgroup_control_path')} "
            f"cgroup_fd_count={ready_fields.get('cgroup_fd_count')} "
            f"uid={ready_fields.get('uid')} gid={ready_fields.get('gid')} "
            f"uid_map={ready_fields.get('uid_map')} cap_eff={ready_fields.get('cap_eff')}",
            flush=True,
        )
        host_pid = _map_namespace_pid_to_host(cgroup_leaf, namespace_pid)

        expected_cgroup_path = LinuxOSEvidenceCollector._expected_cgroup_path_for_leaf(cgroup_leaf)
        assert _proc_cgroup(host_pid) == expected_cgroup_path

        status = _proc_status(host_pid)
        assert status.get("NoNewPrivs") == "1", status
        assert status.get("Seccomp") == "2", status
        assert int(status.get("Seccomp_filters", "0")) >= 2, status
        # /proc/<host-pid>/status reports IDs as mapped in the host's
        # user namespace. Verify both perspectives: the harness reports the
        # inner IDs, while uid_map/gid_map bind them to this non-root runner.
        expected_host_uid = os.getuid()
        expected_host_gid = os.getgid()
        assert [int(value) for value in status.get("Uid", "").split()] == [
            expected_host_uid
        ] * 4, status
        assert [int(value) for value in status.get("Gid", "").split()] == [
            expected_host_gid
        ] * 4, status
        assert _proc_id_map(host_pid, "uid_map") == [(65534, expected_host_uid, 1)]
        assert _proc_id_map(host_pid, "gid_map") == [(65534, expected_host_gid, 1)]
        assert int(status.get("CapEff", "-1"), 16) == 0, status
        for namespace_name in LinuxOSEvidenceCollector.NAMESPACE_NAMES:
            worker_ns = os.readlink(f"/proc/{host_pid}/ns/{namespace_name}")
            supervisor_ns = os.readlink(f"/proc/self/ns/{namespace_name}")
            assert worker_ns != supervisor_ns, (namespace_name, worker_ns, supervisor_ns)
        assert (cgroup_leaf / "memory.max").read_text(encoding="ascii").strip() == str(backend.limits.memory_max_bytes)
        assert (cgroup_leaf / "pids.max").read_text(encoding="ascii").strip() == str(backend.limits.pids_max)
        assert (cgroup_leaf / "cpu.max").read_text(encoding="ascii").strip() == (
            f"{backend.limits.cpu_quota_us} {backend.limits.cpu_period_us}"
        )
        assert LinuxOSEvidenceCollector._mount_workspace_readonly(host_pid)
        assert LinuxOSEvidenceCollector._network_interfaces(host_pid) == ["lo"]
        assert not LinuxOSEvidenceCollector._has_default_route(host_pid)

        usage = backend.cgroup.resource_usage(cgroup_leaf)
        assert set(usage) == {"memory_bytes", "cpu_time_ms"}
        leaf_pin = backend.cgroup.directory_pin(cgroup_leaf)
        assert leaf_pin is not None
        termination_verified = backend.cgroup.kill_all(
            cgroup_leaf, timeout=3.0,
            expected_parent=backend.cgroup.parent,
            directory_pin=leaf_pin,
        )
        assert termination_verified, f"cgroup.kill did not verify populated=0: {cgroup_leaf}"
        assert worker_pidfd is not None
        assert pidfd_poll.poll(3000), (
            f"pidfd did not become readable after cgroup.kill: {worker_identity!r}"
        )
        print("BWRAP_WORKER_PIDFD_EXIT=PASS", flush=True)
        events = (cgroup_leaf / "cgroup.events").read_text(encoding="ascii")
        assert "populated 0" in events.splitlines(), events
        backend.cgroup.remove(cgroup_leaf)
        backend.cgroup.release_pin(cgroup_leaf)
        cgroup_leaf = None
        proc.wait(timeout=3.0)
    finally:
        if worker_pidfd is not None:
            try:
                os.close(worker_pidfd)
            except OSError:
                pass
        if status_r is not None:
            try:
                os.close(status_r)
            except OSError:
                pass
        if bwrap_fd is not None:
            try:
                os.close(bwrap_fd)
            except OSError:
                pass
        if helper_fd is not None:
            try:
                os.close(helper_fd)
            except OSError:
                pass
        if interpreter_fd is not None:
            try:
                os.close(interpreter_fd)
            except OSError:
                pass
        if status_w is not None:
            try:
                os.close(status_w)
            except OSError:
                pass
        if seccomp_fd is not None:
            try:
                os.close(seccomp_fd)
            except OSError:
                pass
        if worker_seccomp_fd is not None:
            try:
                os.close(worker_seccomp_fd)
            except OSError:
                pass
        if worker_bootstrap_fd is not None:
            try:
                os.close(worker_bootstrap_fd)
            except OSError:
                pass
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        if cgroup_leaf is not None:
            try:
                leaf_pin = backend.cgroup.directory_pin(cgroup_leaf)
                if leaf_pin is None:
                    raise RuntimeError("retained cgroup pin is missing during lifecycle cleanup")
                termination_verified = backend.cgroup.kill_all(
                    cgroup_leaf, timeout=3.0,
                    expected_parent=backend.cgroup.parent,
                    directory_pin=leaf_pin,
                )
                if termination_verified:
                    backend.cgroup.remove(cgroup_leaf)
                    backend.cgroup.release_pin(cgroup_leaf)
                    cgroup_leaf = None
                else:
                    print(f"UNVERIFIED_ORPHAN_CGROUP: {cgroup_leaf}", file=sys.stderr)
            except Exception as exc:
                print(
                    f"UNVERIFIED_ORPHAN_CGROUP: {cgroup_leaf}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
        if proc is not None and proc.poll() is None and not termination_verified:
            try:
                proc.kill()  # best-effort leader only; orphan cgroup remains unverified
                proc.wait(timeout=2.0)
            except Exception:
                pass
        if workspace is not None and termination_verified:
            try:
                backend._remove_readonly_workspace(workspace)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v", "-rs"]))
