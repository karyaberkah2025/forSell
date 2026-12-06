from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import hashlib
import pytest

from sandbox.systemd_tcb_controller import SystemdTcbController, TcbBlocked
from sandbox.tcb_state_wal import JournalHead, StopRecoveryJournal
from sandbox.execution_backend import SandboxExecutionBackend
from sandbox.systemd_tcb_client import SystemdTcbClient


def _controller(tmp_path: Path, *, invocation: str, control_group: str):
    system_slice = tmp_path / "system.slice"
    system_slice.mkdir()
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    run_id = "run-" + "a" * 24
    unit = f"frontier-run@{run_id}.service"
    root = system_slice / unit
    root.mkdir()

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = tmp_path
    controller.state_dir = state
    controller.tcb_uid = os.getuid()
    controller.systemctl = "/bin/systemctl"
    controller._runs = {}
    controller._show = lambda name, prop, check=False: {
        "InvocationID": invocation,
        "ControlGroup": control_group,
    }.get(prop, "")

    calls = []

    def run(argv, *, check=True, timeout=None):
        calls.append(tuple(argv))
        if argv[:3] == ["/bin/systemctl", "stop", unit]:
            root.rmdir()
        return SimpleNamespace(stdout="", returncode=0)

    controller._run = run
    return controller, root, unit, calls



def test_stop_oom_provenance_reuses_anchored_snapshot_on_retry():
    entry = SimpleNamespace(
        event="STOP_INTENT",
        body={"oom_kill_count_before": 7},
    )
    assert SystemdTcbController._stop_oom_kill_count_before((entry,), 12) == 7


def test_stop_oom_provenance_accepts_explicit_unavailable_snapshot():
    entry = SimpleNamespace(
        event="STOP_INTENT",
        body={"oom_kill_count_before": None},
    )
    assert SystemdTcbController._stop_oom_kill_count_before((entry,), 12) is None


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"oom_kill_count_before": True},
        {"oom_kill_count_before": -1},
        {"oom_kill_count_before": "7"},
    ],
)
def test_stop_oom_provenance_rejects_missing_or_malformed_snapshot(body):
    entry = SimpleNamespace(event="STOP_INTENT", body=body)
    with pytest.raises(TcbBlocked, match="pre-stop OOM counter"):
        SystemdTcbController._stop_oom_kill_count_before((entry,), 12)


def test_startup_recovery_quarantines_missing_enrollment_record_without_stopping(tmp_path):
    run_id = "run-" + "a" * 24
    unit = f"frontier-run@{run_id}.service"
    controller, root, unit, calls = _controller(
        tmp_path,
        invocation="b" * 32,
        control_group=f"/system.slice/{unit}",
    )

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result == [{
        "run_id": run_id,
        "unit_name": unit,
        "status": "QUARANTINED_NO_ENROLLMENT",
        "reason": "matching cgroup exists without controller start-intent",
    }]
    assert calls == []
    assert root.is_dir()


def test_startup_recovery_blocks_control_group_mismatch_without_stopping(tmp_path):
    run_id = "run-" + "a" * 24
    unit = f"frontier-run@{run_id}.service"
    controller, root, _unit, calls = _controller(
        tmp_path,
        invocation="b" * 32,
        control_group="/system.slice/other.service",
    )

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result == [{
        "run_id": run_id,
        "unit_name": unit,
        "status": "QUARANTINED_NO_ENROLLMENT",
        "reason": "matching cgroup exists without controller start-intent",
    }]
    assert calls == []
    assert root.is_dir()


def test_startup_recovery_ignores_non_reserved_cgroup_names(tmp_path):
    controller, _root, _unit, calls = _controller(
        tmp_path,
        invocation="b" * 32,
        control_group="/system.slice/not-a-frontier-unit.service",
    )
    # The fixture's reserved cgroup is replaced by an unrelated directory.
    reserved = tmp_path / "system.slice" / ("frontier-run@run-" + "a" * 24 + ".service")
    reserved.rmdir()
    (tmp_path / "system.slice" / "ordinary.service").mkdir()

    assert controller.recover_startup_orphans(timeout_seconds=0.2) == []
    assert calls == []

def test_execution_backend_reads_root_owned_tcb_config_not_environment(monkeypatch, tmp_path):
    import json
    import sandbox.execution_backend as backend_module

    monkeypatch.delenv("FRONTIER_TCB_SOCKET", raising=False)
    monkeypatch.delenv("FRONTIER_TCB_UID", raising=False)
    monkeypatch.delenv("FRONTIER_TCB_PUBLIC_KEY_FINGERPRINT", raising=False)
    config_dir = tmp_path / "etc-frontier-tcb"
    config_dir.mkdir()
    config_dir.chmod(0o755)
    config_path = config_dir / "backend.json"
    config_path.write_text(json.dumps({
        "schema": "frontier-backend-tcb-config-v1",
        "socket_path": "/run/frontier-tcb/control.sock",
        "tcb_uid": max(2, os.getuid() + 10),
        "public_key_fingerprint": "a" * 64,
    }), encoding="utf-8")
    config_path.chmod(0o644)

    original_reader = backend_module._read_backend_tcb_config
    monkeypatch.setattr(
        backend_module,
        "_read_backend_tcb_config",
        lambda: original_reader(config_path, expected_owner_uid=os.getuid()),
    )
    backend = SandboxExecutionBackend(
        object(),
        workspace_root=tmp_path,
        require_external_tcb=True,
    )
    assert isinstance(backend.tcb_client, SystemdTcbClient)
    assert backend.tcb_client.socket_path == "/run/frontier-tcb/control.sock"
    assert backend.tcb_client.expected_public_key_fingerprint == "a" * 64


def test_execution_backend_blocks_environment_trust_anchor_override(monkeypatch, tmp_path):
    from sandbox.execution_backend import SandboxUnavailable

    monkeypatch.setenv("FRONTIER_TCB_SOCKET", "/run/attacker/control.sock")
    monkeypatch.setenv("FRONTIER_TCB_UID", "1234")
    monkeypatch.setenv("FRONTIER_TCB_PUBLIC_KEY_FINGERPRINT", "b" * 64)
    with pytest.raises(SandboxUnavailable, match="environment-based TCB trust-anchor override"):
        SandboxExecutionBackend(
            object(),
            workspace_root=tmp_path,
            require_external_tcb=True,
        )


def test_backend_tcb_config_rejects_non_root_style_permissions(tmp_path):
    import json
    from sandbox.execution_backend import _read_backend_tcb_config, SandboxUnavailable

    config_dir = tmp_path / "frontier-tcb"
    config_dir.mkdir()
    config_dir.chmod(0o775)
    config_path = config_dir / "backend.json"
    config_path.write_text(json.dumps({
        "schema": "frontier-backend-tcb-config-v1",
        "socket_path": "/run/frontier-tcb/control.sock",
        "tcb_uid": 990,
        "public_key_fingerprint": "c" * 64,
    }), encoding="utf-8")
    config_path.chmod(0o644)
    with pytest.raises(SandboxUnavailable, match="0755"):
        _read_backend_tcb_config(config_path, expected_owner_uid=os.getuid())


def test_tcb_backend_owner_liveness_is_pid_starttime_and_boot_bound():
    from dataclasses import replace

    controller = object.__new__(SystemdTcbController)
    run_id = "run-" + "a" * 24
    from sandbox.run_envelope import RunEnvelopeIdentity, build_enrollment_record_digest
    identity = RunEnvelopeIdentity(
        run_id=run_id,
        unit_name=f"frontier-run@{run_id}.service",
        invocation_id="b" * 32,
        control_group=f"/system.slice/frontier-run@{run_id}.service",
        cgroup_dev=1, cgroup_ino=2,
        delegated_parent="/system.slice", parent_dev=1, parent_ino=3,
        cgroup_type="domain", policy_digest="c" * 64,
        payload_digest="d" * 64,
        backend_pid=os.getpid(), backend_uid=os.getuid(), backend_gid=os.getgid(),
        backend_start_time=controller._proc_start_time(os.getpid()),
        backend_boot_id=controller._current_boot_id(),
        enrollment_record_digest="0" * 64,
    )
    identity = replace(
        identity,
        enrollment_record_digest=build_enrollment_record_digest(identity),
    )
    assert controller._backend_owner_is_live(identity)
    assert not controller._backend_owner_is_live(
        replace(identity, backend_start_time="1")
    )
    assert not controller._backend_owner_is_live(
        replace(identity, backend_boot_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    )


class _StartupTcbClient:
    def __init__(self, active_run_ids=()):
        self.active_run_ids = list(active_run_ids)

    def ping(self):
        return {
            "startup_recovery_complete": True,
            "active_run_ids": self.active_run_ids,
        }


def _workspace_backend(tmp_path: Path, active_run_ids=()):
    backend = object.__new__(SandboxExecutionBackend)
    backend.workspace_root = tmp_path
    backend.tcb_client = _StartupTcbClient(active_run_ids)
    backend.require_external_tcb = True
    return backend


def _write_owner_marker(backend, workspace: Path, *, pid: int, start_time: str, boot_id: str):
    import json

    marker = backend._workspace_owner_marker(workspace)
    payload = {
        "schema": "frontier-workspace-owner-v1",
        "workspace_name": workspace.name,
        "run_id": workspace.name[len("frontier-"):].rsplit("-", 1)[0],
        "boot_id": boot_id,
        "pid": pid,
        "process_start_time": start_time,
    }
    marker.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    marker.chmod(0o400)


def test_startup_workspace_recovery_removes_dead_backend_lease(tmp_path):
    backend = _workspace_backend(tmp_path)
    run_id = "run-" + "a" * 24
    workspace = tmp_path / f"frontier-{run_id}-stale123"
    workspace.mkdir()
    workspace.chmod(0o555)
    _write_owner_marker(
        backend,
        workspace,
        pid=2147483647,
        start_time="1",
        boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    )

    recovered = backend.recover_startup_workspaces()

    assert recovered == (workspace.name,)
    assert not workspace.exists()
    assert not backend._workspace_owner_marker(workspace).exists()


def test_startup_workspace_recovery_preserves_live_backend_process(tmp_path):
    backend = _workspace_backend(tmp_path)
    run_id = "run-" + "b" * 24
    workspace = tmp_path / f"frontier-{run_id}-live123"
    workspace.mkdir()
    workspace.chmod(0o555)
    _write_owner_marker(
        backend,
        workspace,
        pid=os.getpid(),
        start_time=backend._current_process_start_time(os.getpid()),
        boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    )

    assert backend.recover_startup_workspaces() == ()
    assert workspace.is_dir()


def test_startup_workspace_recovery_preserves_tcb_active_run_even_if_owner_is_dead(tmp_path):
    backend = _workspace_backend(tmp_path, ["run-" + "c" * 24])
    run_id = "run-" + "c" * 24
    workspace = tmp_path / f"frontier-{run_id}-active123"
    workspace.mkdir()
    workspace.chmod(0o555)
    _write_owner_marker(
        backend,
        workspace,
        pid=2147483647,
        start_time="1",
        boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    )

    assert backend.recover_startup_workspaces() == ()
    assert workspace.is_dir()


def test_startup_workspace_recovery_preserves_legacy_workspace_without_marker(tmp_path):
    backend = _workspace_backend(tmp_path)
    workspace = tmp_path / f"frontier-{'run-' + 'd' * 24}-legacy123"
    workspace.mkdir()
    workspace.chmod(0o555)

    assert backend.recover_startup_workspaces() == ()
    assert workspace.is_dir()



def test_tcb_daemon_close_preserves_active_systemd_run_for_next_adoption():
    controller = object.__new__(SystemdTcbController)
    run_id = "run-" + "f" * 24
    handle = SimpleNamespace(identity=SimpleNamespace(run_id=run_id))
    controller._runs = {run_id: handle}
    closed = []
    controller.stop_exact_invocation = lambda *_args, **_kwargs: (_ for _ in ()).throw(
        AssertionError("daemon shutdown must not stop an active run")
    )
    controller.close_run = lambda current: (
        closed.append(current),
        controller._runs.pop(run_id, None),
    )
    controller.launcher_fd = os.open("/dev/null", os.O_RDONLY)
    controller.private_key_fd = os.open("/dev/null", os.O_RDONLY)
    launcher_fd = controller.launcher_fd
    private_key_fd = controller.private_key_fd

    controller.close()

    assert closed == [handle]
    assert controller._runs == {}
    with pytest.raises(OSError):
        os.fstat(launcher_fd)
    with pytest.raises(OSError):
        os.fstat(private_key_fd)


class _MemoryAnchor:
    def __init__(self):
        self.heads = {}

    def read_head(self, run_id):
        return self.heads.get(run_id, JournalHead())

    def compare_and_swap(self, run_id, expected, replacement):
        if self.read_head(run_id) != expected:
            return False
        if replacement.sequence != expected.sequence + 1:
            return False
        self.heads[run_id] = replacement
        return True


def _write_unenrolled_start_intent(controller, *, start_job_done, cgroup_present):
    run_id = "run-" + "e" * 24
    unit = controller._unit_name(run_id)
    record = {
        "schema": "frontier-tcb-start-intent-v1",
        "sequence": 1,
        "run_id": run_id,
        "unit_name": unit,
        "controller_nonce": "9" * 64,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "created_unix_ns": 1,
        "policy_digest": "a" * 64,
        "payload_digest": "b" * 64,
        "operation_capability_hashes": {
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
        "backend_owner": {
            "pid": 123,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "456",
            "boot_id": "11111111-2222-3333-4444-555555555555",
        },
    }
    payload = StopRecoveryJournal.canonical_bytes(record)
    path = controller.state_dir / f"{run_id}.start-intent.json"
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o400,
    )
    try:
        os.write(fd, payload)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
    finally:
        os.close(fd)
    digest = hashlib.sha256(payload).hexdigest()
    journal = StopRecoveryJournal(
        controller.state_dir,
        run_id,
        uid=controller.tcb_uid,
        gid=controller.tcb_gid,
        anchor=controller.wal_anchor,
    )
    journal.append(
        "RUN_START_INTENT",
        controller._run_start_intent_body(record, digest),
    )
    if start_job_done:
        journal.append("START_JOB_DONE", {
            "sender": ":1.42",
            "job_path": "/org/freedesktop/systemd1/job/42",
            "unit_name": unit,
            "result": "done",
        })
    if cgroup_present:
        root = controller.cgroup_root / "system.slice" / unit
        root.mkdir()
    return run_id, unit


def _un_enrolled_recovery_controller(tmp_path):
    system_slice = tmp_path / "system.slice"
    system_slice.mkdir()
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = tmp_path
    controller.state_dir = state
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller.wal_anchor = _MemoryAnchor()
    controller._runs = {}
    controller._pending_unit_pins = {}
    return controller


def test_startup_recovery_inventories_start_intent_without_cgroup_or_enrollment(tmp_path):
    controller = _un_enrolled_recovery_controller(tmp_path)
    run_id, unit = _write_unenrolled_start_intent(
        controller, start_job_done=False, cgroup_present=False
    )

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result == [{
        "run_id": run_id,
        "unit_name": unit,
        "status": "QUARANTINED_START_INTENT_NO_ENROLLMENT",
        "reason": "start side-effect outcome is ambiguous; no Stop/NoSuchUnit inference",
        "systemd_cgroup_present": "false",
    }]


def test_startup_recovery_quarantines_anchored_start_without_enrollment_and_never_stops(tmp_path):
    controller = _un_enrolled_recovery_controller(tmp_path)
    run_id, unit = _write_unenrolled_start_intent(
        controller, start_job_done=True, cgroup_present=True
    )
    calls = []
    controller._run = lambda argv, **kwargs: calls.append(tuple(argv))

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result == [{
        "run_id": run_id,
        "unit_name": unit,
        "status": "QUARANTINED_START_JOB_NO_ENROLLMENT",
        "reason": "StartUnit completion is anchored but signed enrollment is absent",
        "systemd_cgroup_present": "true",
    }]
    assert calls == []
    assert (controller.cgroup_root / "system.slice" / unit).is_dir()


def test_startup_recovery_quarantines_start_intent_with_unverifiable_anchor(tmp_path):
    controller = _un_enrolled_recovery_controller(tmp_path)
    run_id, unit = _write_unenrolled_start_intent(
        controller, start_job_done=True, cgroup_present=False
    )
    controller.wal_anchor = None

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result[0]["run_id"] == run_id
    assert result[0]["unit_name"] == unit
    assert result[0]["status"] == "QUARANTINED_UNTRUSTED_START_CHAIN"
    assert "anchor" in result[0]["reason"].lower()



@pytest.mark.parametrize("owner_live", [True, False])
def test_startup_retry_quarantines_unverified_handle_without_stopping_or_closing_pin(
    tmp_path, owner_live
):
    system_slice = tmp_path / "system.slice"
    system_slice.mkdir()
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    run_id = "run-" + "f" * 24
    unit = f"frontier-run@{run_id}.service"
    (state / f"{run_id}.enrollment.json").write_text("existing enrollment marker")

    pin = SimpleNamespace(_closed=False)
    identity = SimpleNamespace(run_id=run_id)
    handle = SimpleNamespace(identity=identity, systemd_pin=pin)
    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = tmp_path
    controller.state_dir = state
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._runs = {run_id: handle}
    controller._pending_unit_pins = {}
    controller._backend_owner_is_live = lambda _identity: owner_live
    stop_calls = []

    def stop(current_identity, _timeout):
        stop_calls.append(current_identity)
        raise TcbBlocked("Stop outcome remains ambiguous")

    controller.stop_exact_invocation = stop

    result = controller.recover_startup_orphans(timeout_seconds=0.2)

    assert result[0]["run_id"] == run_id
    assert result[0]["unit_name"] == unit
    # Liveness by itself does not make a fabricated in-memory handle
    # recoverable. Missing durable start-intent/nonce/WAL proof must quarantine
    # the handle and preserve the UnitPin without issuing StopUnit.
    assert result[0]["status"] == "QUARANTINED"
    assert stop_calls == []
    assert controller._pending_unit_pins[run_id] is pin
    assert pin._closed is False
    assert controller._runs[run_id] is handle
