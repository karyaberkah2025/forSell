from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandbox.systemd_tcb_controller import (
    SystemdTcbController,
    SystemdTcbLimits,
    TcbBlocked,
    _normalize_invocation_id,
)
from sandbox.execution_backend import SandboxLimits
from sandbox.run_envelope import CgroupDirectoryPin



@pytest.mark.parametrize(
    "value",
    [
        bytes.fromhex("0123456789abcdef0123456789abcdef"),
        list(bytes.fromhex("0123456789abcdef0123456789abcdef")),
        tuple(bytes.fromhex("0123456789abcdef0123456789abcdef")),
        "0123456789abcdef0123456789abcdef",
    ],
)
def test_systemd_invocation_id_normalizes_dbus_byte_array(value):
    assert _normalize_invocation_id(value) == "0123456789abcdef0123456789abcdef"


@pytest.mark.parametrize(
    "value",
    [
        None,
        b"short",
        bytes(range(15)),
        [0] * 15,
        [0] * 15 + [256],
        "not-a-systemd-invocation-id",
        "0" * 32,
        bytes(16),
        [0] * 16,
    ],
)
def test_systemd_invocation_id_rejects_malformed_dbus_values(value):
    assert _normalize_invocation_id(value) is None


def test_tcb_terminates_only_the_enrollment_pinned_domain_cgroup(tmp_path):
    parent = tmp_path / "system.slice"
    root = parent / ("frontier-run@run-" + "a" * 24 + ".service")
    root.mkdir(parents=True)
    (root / "cgroup.type").write_text("domain\n", encoding="ascii")
    (root / "cgroup.kill").write_text("", encoding="ascii")

    root_pin = CgroupDirectoryPin.open(root)
    parent_pin = CgroupDirectoryPin.open(parent)
    root_st = os.fstat(root_pin.fd)
    parent_st = os.fstat(parent_pin.fd)
    handle = SimpleNamespace(
        root_pin=root_pin,
        parent_pin=parent_pin,
        root_path=root,
        identity=SimpleNamespace(
            cgroup_dev=root_st.st_dev,
            cgroup_ino=root_st.st_ino,
            parent_dev=parent_st.st_dev,
            parent_ino=parent_st.st_ino,
        ),
        cgroup_kill_requested=False,
    )
    controller = object.__new__(SystemdTcbController)
    try:
        controller._terminate_delegated_cgroup(handle)
        assert (root / "cgroup.kill").read_text(encoding="ascii") == "1\n"
        assert handle.cgroup_kill_requested is True

        # Retry in the same TCB process is idempotent.
        controller._terminate_delegated_cgroup(handle)
        assert (root / "cgroup.kill").read_text(encoding="ascii") == "1\n"
    finally:
        root_pin.close()
        parent_pin.close()


def test_tcb_refuses_cgroup_kill_when_enrolled_inode_changes(tmp_path):
    parent = tmp_path / "system.slice"
    root = parent / ("frontier-run@run-" + "b" * 24 + ".service")
    root.mkdir(parents=True)
    (root / "cgroup.type").write_text("domain\n", encoding="ascii")
    (root / "cgroup.kill").write_text("", encoding="ascii")

    root_pin = CgroupDirectoryPin.open(root)
    parent_pin = CgroupDirectoryPin.open(parent)
    root_st = os.fstat(root_pin.fd)
    parent_st = os.fstat(parent_pin.fd)
    handle = SimpleNamespace(
        root_pin=root_pin,
        parent_pin=parent_pin,
        root_path=root,
        identity=SimpleNamespace(
            cgroup_dev=root_st.st_dev,
            cgroup_ino=root_st.st_ino + 1,
            parent_dev=parent_st.st_dev,
            parent_ino=parent_st.st_ino,
        ),
        cgroup_kill_requested=False,
    )
    controller = object.__new__(SystemdTcbController)
    try:
        with pytest.raises(TcbBlocked, match="identity changed"):
            controller._terminate_delegated_cgroup(handle)
        assert (root / "cgroup.kill").read_text(encoding="ascii") == ""
    finally:
        root_pin.close()
        parent_pin.close()


def test_worker_dac_scan_rejects_group_writable_cgroup_kill(tmp_path):
    cgroup_root = tmp_path / "cgroup"
    parent = cgroup_root / "system.slice"
    root = parent / ("frontier-run@run-" + "a" * 24 + ".service")
    leaf = root / "init"
    for directory in (cgroup_root, parent, root, leaf):
        directory.mkdir(parents=True)
        (directory / "cgroup.procs").write_text("", encoding="ascii")
        (directory / "cgroup.kill").write_text("", encoding="ascii")
        os.chmod(directory, 0o755)
        os.chmod(directory / "cgroup.procs", 0o200)
        os.chmod(directory / "cgroup.kill", 0o220)

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = os.getuid() + 1
    controller.worker_gid = os.getgid()
    controller.backend_uid = os.getuid()
    controller.backend_gid = os.getgid() + 1

    # A worker with the cgroup.kill group cannot pass the DAC proof.
    assert controller._verify_worker_dac_containment(parent, root, leaf) is False

    # A worker with a different primary group cannot write the backend group file.
    controller.worker_gid = os.getgid() + 2
    assert controller._verify_worker_dac_containment(parent, root, leaf) is True


def test_tcb_service_keeps_cgroup_write_dac_scoped_and_unprivileged():
    unit = (
        Path(__file__).resolve().parents[1] / "systemd/frontier-tcb.service"
    ).read_text(encoding="utf-8")
    assert "User=frontier-tcb" in unit
    assert "Group=frontier-tcb" in unit
    assert "SupplementaryGroups=frontier-backend" in unit
    assert "ProtectControlGroups=no" in unit
    assert "ProtectControlGroups=yes" not in unit
    run_unit = (
        Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service"
    ).read_text(encoding="utf-8")
    assert "ExecStartPost=/usr/bin/python3 /usr/libexec/frontier/cgroup_delegate_setup.py %n" in run_unit
    assert "ProtectControlGroups=no" in run_unit
    assert "NoNewPrivileges=yes" in unit
    assert "CapabilityBoundingSet=" in unit
    assert "AmbientCapabilities=" in unit


def test_closed_cgroup_proof_fd_is_unknown_not_dead(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    parent = tmp_path
    contents = {
        "cgroup.events": "populated 0\n",
        "cgroup.procs": "",
        "pids.current": "0\n",
        "memory.events": "oom_kill 0\n",
    }
    for name, value in contents.items():
        (root / name).write_text(value, encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_st = os.fstat(root_fd)
    parent_st = os.fstat(parent_fd)
    proof_fds = {}
    try:
        for name in contents:
            fd = os.open(root / name, os.O_RDONLY)
            st = os.fstat(fd)
            proof_fds[name] = (fd, st.st_dev, st.st_ino)
        os.close(proof_fds["cgroup.events"][0])
        handle = SimpleNamespace(
            root_pin=SimpleNamespace(fd=root_fd),
            parent_pin=SimpleNamespace(fd=parent_fd),
            identity=SimpleNamespace(
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
            ),
            cgroup_proof_fds=proof_fds,
        )
        controller = object.__new__(SystemdTcbController)
        snapshot = controller._read_cgroup_proof_snapshot(handle)
        assert snapshot["state"] == "unknown"
        assert snapshot["populated"] is None
        assert snapshot["procs_empty"] is None
        assert snapshot["pids_current"] is None
    finally:
        for name, (fd, _dev, _ino) in proof_fds.items():
            if name == "cgroup.events":
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(root_fd)
        os.close(parent_fd)


def test_cgroup_proof_snapshot_reads_pinned_memory_events(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    contents = {
        "cgroup.events": "populated 0\n",
        "cgroup.procs": "",
        "pids.current": "0\n",
        "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 3\n",
    }
    for name, value in contents.items():
        (root / name).write_text(value, encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    parent_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    proof_fds = {}
    try:
        root_st = os.fstat(root_fd)
        parent_st = os.fstat(parent_fd)
        for name in contents:
            fd = os.open(root / name, os.O_RDONLY)
            st = os.fstat(fd)
            proof_fds[name] = (fd, st.st_dev, st.st_ino)
        handle = SimpleNamespace(
            root_pin=SimpleNamespace(fd=root_fd),
            parent_pin=SimpleNamespace(fd=parent_fd),
            identity=SimpleNamespace(
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
            ),
            cgroup_proof_fds=proof_fds,
        )
        controller = object.__new__(SystemdTcbController)
        snapshot = controller._read_cgroup_proof_snapshot(handle)
        assert snapshot["state"] == "empty"
        assert snapshot["oom_kill_count"] == 3
    finally:
        for fd, _dev, _ino in proof_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(root_fd)
        os.close(parent_fd)


def test_oom_counter_uses_the_enrollment_pinned_memory_events_fd(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    memory_events = root / "memory.events"
    memory_events.write_text("low 0\nhigh 0\noom 0\noom_kill 4\n", encoding="ascii")
    fd = os.open(memory_events, os.O_RDONLY)
    st = os.fstat(fd)
    handle = SimpleNamespace(
        cgroup_proof_fds={"memory.events": (fd, st.st_dev, st.st_ino)},
        root_pin=SimpleNamespace(
            open_child=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("must not reopen memory.events by pathname")
            )
        ),
    )
    try:
        assert SystemdTcbController._read_oom_kill_count(handle) == 4
    finally:
        os.close(fd)


def test_oom_counter_fails_closed_when_pinned_memory_events_is_unavailable():
    handle = SimpleNamespace(cgroup_proof_fds={})
    with pytest.raises(TcbBlocked, match="pinned memory.events"):
        SystemdTcbController._read_oom_kill_count(handle)


def test_tcb_limits_reject_nonpositive_and_non_integer_values():
    with pytest.raises(ValueError):
        SystemdTcbLimits(tasks_max=0).validate()
    with pytest.raises(ValueError):
        SystemdTcbLimits(memory_max_bytes=True).validate()


def test_worker_must_not_share_tcb_uid_or_gid():
    with pytest.raises(ValueError, match="distinct UID and GID"):
        SystemdTcbController(
            tcb_uid=os.getuid(),
            tcb_gid=os.getgid(),
            worker_uid=os.getuid(),
            worker_gid=os.getgid() + 1,
            backend_uid=os.getuid() + 2,
            backend_gid=os.getgid() + 2,
            private_key_path="/not/opened",
            key_id="tcb-test",
            expected_public_key_fingerprint="a" * 64,
            state_dir="/not/opened",
            launcher_path="/not/opened",
            launcher_sha256="b" * 64,
        )


def test_run_unit_name_is_strictly_scoped():
    controller = object.__new__(SystemdTcbController)
    run_id = "run-" + "a" * 24
    assert controller._unit_name(run_id) == f"frontier-run@{run_id}.service"


@pytest.mark.parametrize(
    "run_id",
    [
        "attacker.service",
        "../run-" + "a" * 24,
        "run-" + "a" * 23,
        "run-" + "a" * 25,
        "RUN-" + "a" * 24,
        "run-" + "A" * 24,
        "run-" + "a" * 23 + "/",
        "run-" + "a" * 23 + "@",
        "run-" + "a" * 23 + "\\",
        "run-" + "a" * 23 + "é",
        "run-" + "a" * 24 + ".service",
    ],
)
def test_run_unit_name_rejects_systemd_escape_and_path_metacharacters(run_id):
    controller = object.__new__(SystemdTcbController)
    with pytest.raises(ValueError):
        controller._unit_name(run_id)


def test_systemd_run_template_uses_no_unescaped_instance_specifier():
    template = Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service"
    lines = template.read_text(encoding="utf-8").splitlines()
    specifier_lines = [line for line in lines if "%i" in line or "%I" in line]
    assert specifier_lines == ["Description=FRONTIER isolated run envelope %i"]


def test_tcb_policy_digest_binds_unit_policy_worker_and_launcher():
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001
    controller.launcher_sha256 = "c" * 64
    controller.launcher_path = "/usr/libexec/frontier/frontier-clone3-launcher"
    manifest = {
        "schema_version": 1,
        "bwrap_binary_sha256": "a" * 64,
        "bwrap_argv": [],
        "helper_argv": [],
        "worker_interpreter_argv": [],
        "mount_layout": [],
        "namespace_flags": [],
        "uid": 65534,
        "gid": 65534,
        "seccomp_bwrap_sha256": "b" * 64,
        "seccomp_worker_sha256": "c" * 64,
        "seccomp_filter_mode": "strict",
        "seccomp_layers": [],
        "no_new_privs": True,
        "cgroup_controllers": {},
        "rlimits": {},
        "rlimits_inherited": {},
        "runtime_limits": {},
        "enforcement_status": {},
        "apparmor_profile": "UNVERIFIED",
        "cgroup_bpf_policy_sha256": "UNVERIFIED",
        "helper_sha256": "d" * 64,
        "worker_bootstrap_sha256": "e" * 64,
        "interpreter_sha256": "f" * 64,
        "payload_binding": {
            "schema": "frontier-payload-binding-v1",
            "source_sha256": "1" * 64,
            "source_size": 7,
            "input_sha256": "2" * 64,
            "input_size": 2,
            "payload_sha256": "3" * 64,
            "payload_size": 64,
        },
        "backend_owner": {
            "pid": 12345,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "123",
            "boot_id": "11111111-2222-3333-4444-555555555555",
        },
        **controller.policy_binding(),
    }
    first, policy = controller._canonical_policy_digest(manifest)
    changed = dict(manifest)
    changed["uid"] = 65533
    second, _ = controller._canonical_policy_digest(changed)
    assert first != second
    assert policy["Type"] == "exec"
    assert policy["Restart"] == "no"
    assert policy["Delegate"] == "yes"
    assert policy["DelegateSubgroup"] == "init"
    assert policy["KillMode"] == "control-group"
    assert manifest["systemd_unit_policy"]["User"] == "frontier-backend"


def test_run_template_pins_one_shot_control_group_lifecycle():

    unit = (Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service").read_text(
        encoding="utf-8"
    )
    assert "Type=exec" in unit
    assert "Restart=no" in unit
    assert "KillMode=control-group" in unit
    assert "OOMPolicy=kill" in unit
    assert "ExecStart=/usr/bin/sleep infinity" in unit
    assert "MainPID must never be treated as worker identity" in unit


def test_host_cgroup_tree_proves_worker_cannot_write_outside_envelope():
    from pathlib import Path

    cgroup_root = Path("/sys/fs/cgroup")
    if not (cgroup_root / "system.slice").is_dir():
        pytest.skip("host does not expose the expected system.slice cgroup tree")
    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001
    assert controller._verify_worker_dac_containment(
        cgroup_root / "system.slice"
    ) is True


def test_worker_dac_closure_premise_rejects_writable_sibling_cgroup(tmp_path):
    cgroup_root = tmp_path / "cgroup"
    parent = cgroup_root / "system.slice"
    root = parent / ("frontier-run@run-" + "a" * 24 + ".service")
    leaf = root / "init"
    sibling = parent / "other.service"
    for directory in (cgroup_root, parent, root, leaf, sibling):
        directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        (directory / "cgroup.procs").write_text("", encoding="ascii")
        (directory / "cgroup.procs").chmod(0o644)
        (directory / "cgroup.kill").write_text("", encoding="ascii")
        (directory / "cgroup.kill").chmod(0o220)

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001

    assert controller._verify_worker_dac_containment(parent, root, leaf) is True
    (sibling / "cgroup.procs").chmod(0o666)
    assert controller._verify_worker_dac_containment(parent, root, leaf) is False


def test_worker_dac_closure_premise_rejects_writable_ancestor_directory(tmp_path):
    cgroup_root = tmp_path / "cgroup"
    parent = cgroup_root / "system.slice"
    root = parent / ("frontier-run@run-" + "b" * 24 + ".service")
    leaf = root / "init"
    for directory in (cgroup_root, parent, root, leaf):
        directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        (directory / "cgroup.procs").write_text("", encoding="ascii")
        (directory / "cgroup.procs").chmod(0o644)
        (directory / "cgroup.kill").write_text("", encoding="ascii")
        (directory / "cgroup.kill").chmod(0o220)

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001

    assert controller._verify_worker_dac_containment(parent, root, leaf) is True
    parent.chmod(0o777)
    assert controller._verify_worker_dac_containment(parent, root, leaf) is False


def test_tcb_owns_resource_controls_at_unit_root_not_init_leaf(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "a" * 24
    root = tmp_path / "frontier-run@unit.service"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")

    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits(
        tasks_max=SandboxLimits().pids_max,
        memory_max_bytes=SandboxLimits().memory_max_bytes,
    )
    controller._runs = {run_id: handle}
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "Type": "exec",
        "Restart": "no",
        "User": "frontier-backend",
        "Slice": "system.slice",
        "Group": "frontier-backend",
        "Delegate": "yes",
        "DelegateSubgroup": "init",
        "KillMode": "control-group",
        "TimeoutStopUSec": "5s",
        "TasksMax": str(SandboxLimits().pids_max),
        "MemoryMax": str(SandboxLimits().memory_max_bytes),
        "RuntimeMaxUSec": "2min",
        "OOMPolicy": "kill",
    }
    controller._show = lambda unit, name, check=False: handle.unit_policy[name]
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is True
        assert result["authority"] == "systemd-unit-cgroup-root"
        assert result["observed"] == root_values
        assert not (leaf / "memory.max").exists()
        assert handle.resource_policy_verified is True
    finally:
        os.close(leaf_fd)
        os.close(root_fd)


def test_tcb_rejects_unit_root_limits_more_permissive_than_manifest(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "b" * 24
    root = tmp_path / "root"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(2 * SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")

    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller._runs = {run_id: handle}
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "User": "frontier-backend",
        "Slice": "system.slice",
        "Group": "frontier-backend",
        "Delegate": "yes",
        "DelegateSubgroup": "init",
        "KillMode": "control-group",
        "TimeoutStopUSec": "5s",
        "TasksMax": str(SandboxLimits().pids_max),
        "MemoryMax": str(SandboxLimits().memory_max_bytes),
        "RuntimeMaxUSec": "2min",
        "OOMPolicy": "kill",
    }
    controller._show = lambda unit, name, check=False: handle.unit_policy[name]
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is False
        assert result["no_more_permissive_than_requested"] is False
        assert handle.resource_policy_verified is False
    finally:
        os.close(leaf_fd)
        os.close(root_fd)



def test_tcb_rejects_systemd_unit_policy_drift_even_when_cgroup_files_match(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "c" * 24
    root = tmp_path / "root"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    unit_policy = {"TasksMax": str(SandboxLimits().pids_max), "MemoryMax": str(SandboxLimits().memory_max_bytes)}
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(
            run_id=run_id, unit_name="frontier-run@unit.service"
        ),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        unit_policy=unit_policy,
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller._runs = {run_id: handle}
    controller._show = lambda unit, name, check=False: (
        "999" if name == "TasksMax" else unit_policy[name]
    )
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is False
        assert result["systemd_unit_policy_verified"] is False
        assert handle.resource_policy_verified is False
    finally:
        os.close(leaf_fd)
        os.close(root_fd)


def test_observe_after_stop_refuses_unanchored_handle_before_claiming_confinement(tmp_path):
    from types import SimpleNamespace

    root = tmp_path / "run"
    root.mkdir()
    parent_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_stat = os.fstat(root_fd)
    parent_stat = os.fstat(parent_fd)
    identity = SimpleNamespace(
        run_id="run-" + "d" * 24,
        unit_name="frontier-run@unit.service",
        invocation_id="a" * 32,
        control_group="/system.slice/frontier-run@unit.service",
        cgroup_dev=root_stat.st_dev,
        cgroup_ino=root_stat.st_ino,
        delegated_parent="/system.slice",
        parent_dev=parent_stat.st_dev,
        parent_ino=parent_stat.st_ino,
        policy_digest="b" * 64,
        enrollment_record_digest="c" * 64,
        cgroup_type="domain",
    )
    handle = SimpleNamespace(
        identity=identity,
        root_pin=SimpleNamespace(fd=root_fd),
        parent_pin=SimpleNamespace(fd=parent_fd, path=tmp_path),
        root_path=root,
        resource_policy_verified=True,
        leaf_policy_verified=True,
        closure_premise_verified=True,
        restart_policy="no",
        n_restarts=0,
        unit_result="signal",
        oom_kill_count=0,
        finalizer_kill_attributed=True,
    )
    controller = SimpleNamespace(
        tcb_authority_present=True,
        _runs={identity.run_id: handle},
        _verify_enrollment_record=lambda _handle: True,
        _verify_worker_dac_containment=lambda *_args: True,
        _show=lambda _unit, prop, check=False: {
            "ActiveState": "inactive",
            "SubState": "dead",
            "InvocationID": identity.invocation_id,
            "ControlGroup": identity.control_group,
            "Restart": "no",
            "NRestarts": "0",
            "Result": "signal",
        }.get(prop, ""),
    )
    try:
        root.rmdir()
        with pytest.raises(TcbBlocked, match="durable start-intent proof is unavailable"):
            SystemdTcbController.observe_after_stop(controller, identity)
    finally:
        os.close(root_fd)
        os.close(parent_fd)



def test_tcb_and_backend_default_resource_limits_are_aligned():
    backend_limits = SandboxLimits()
    tcb_limits = SystemdTcbLimits()
    assert tcb_limits.tasks_max == backend_limits.pids_max
    assert tcb_limits.memory_max_bytes == backend_limits.memory_max_bytes
    assert tcb_limits.cpu_quota_percent == 100


def test_start_intent_is_durable_single_use_and_binds_backend(tmp_path):
    import hashlib
    import json
    import stat

    controller = object.__new__(SystemdTcbController)
    controller.state_dir = tmp_path
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"

    run_id = "run-" + "a" * 24
    policy_digest = "1" * 64
    payload_digest = "2" * 64
    path, nonce, digest = controller._persist_start_intent(
        run_id=run_id,
        unit_name=controller._unit_name(run_id),
        policy_digest=policy_digest,
        payload_digest=payload_digest,
        peer_pid=123,
        peer_uid=1001,
        peer_gid=1001,
        backend_start_time="456",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
    )

    raw = path.read_bytes()
    record = json.loads(raw)
    st = path.stat(follow_symlinks=False)
    assert stat.S_ISREG(st.st_mode)
    assert st.st_uid == controller.tcb_uid
    assert stat.S_IMODE(st.st_mode) == 0o400
    assert record["schema"] == "frontier-tcb-start-intent-v1"
    assert record["sequence"] == 1
    assert record["run_id"] == run_id
    assert record["unit_name"] == controller._unit_name(run_id)
    assert record["controller_nonce"] == nonce
    assert len(nonce) == 64
    assert record["policy_digest"] == policy_digest
    assert record["payload_digest"] == payload_digest
    assert record["backend_owner"]["pid"] == 123
    assert hashlib.sha256(raw).hexdigest() == digest

    with pytest.raises(FileExistsError):
        controller._persist_start_intent(
            run_id=run_id,
            unit_name=controller._unit_name(run_id),
            policy_digest=policy_digest,
            payload_digest=payload_digest,
            peer_pid=123,
            peer_uid=1001,
            peer_gid=1001,
            backend_start_time="456",
            backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
        )


def test_start_intent_rejects_mismatched_unit_name(tmp_path):
    controller = object.__new__(SystemdTcbController)
    controller.state_dir = tmp_path
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"
    with pytest.raises(Exception, match="canonical run ID"):
        controller._persist_start_intent(
            run_id="run-" + "a" * 24,
            unit_name="attacker.service",
            policy_digest="1" * 64,
            payload_digest="2" * 64,
            peer_pid=123,
            peer_uid=1001,
            peer_gid=1001,
            backend_start_time="456",
            backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
        )


def test_close_run_attempts_parent_and_unitpin_after_root_pin_close_error(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "c" * 24
    calls = []

    class FaultingPin:
        def __init__(self, name, *, raises=False):
            self.name = name
            self.raises = raises

        def close(self):
            calls.append(self.name)
            if self.raises:
                raise OSError(f"{self.name} close failed")

    class UnitPin:
        _closed = False

        def close(self):
            calls.append("unit")
            self._closed = True

    read_fd, write_fd = os.pipe()
    unit_pin = UnitPin()
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        cgroup_proof_fds={},
        leaf_fd=read_fd,
        root_pin=FaultingPin("root", raises=True),
        parent_pin=FaultingPin("parent"),
        systemd_pin=unit_pin,
    )
    controller = object.__new__(SystemdTcbController)
    controller._runs = {run_id: handle}
    controller._pending_unit_pins = {}

    try:
        with pytest.raises(RuntimeError, match="cgroup root"):
            controller.close_run(handle)
        assert calls == ["root", "parent", "unit"]
        assert run_id not in controller._runs
        assert controller._pending_unit_pins == {}
        assert handle.leaf_fd == -1
        with pytest.raises(OSError):
            os.fstat(read_fd)
        assert handle.systemd_pin is None
    finally:
        os.close(write_fd)
        try:
            os.close(read_fd)
        except OSError:
            pass


def test_close_run_retains_unitpin_when_connection_close_is_uncertain():
    from types import SimpleNamespace

    run_id = "run-" + "d" * 24

    class ClosedStateUncertainUnitPin:
        _closed = False

        def close(self):
            raise OSError("bus connection close acknowledgement failed")

    unit_pin = ClosedStateUncertainUnitPin()
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        cgroup_proof_fds={},
        leaf_fd=-1,
        root_pin=SimpleNamespace(close=lambda: None),
        parent_pin=SimpleNamespace(close=lambda: None),
        systemd_pin=unit_pin,
    )
    controller = object.__new__(SystemdTcbController)
    controller._runs = {run_id: handle}
    controller._pending_unit_pins = {}

    with pytest.raises(RuntimeError, match="systemd UnitPin"):
        controller.close_run(handle)

    assert run_id not in controller._runs
    assert controller._pending_unit_pins[run_id] is unit_pin
    assert handle.systemd_pin is None


def test_cgroup_proof_fd_close_errors_do_not_skip_other_fds_or_retry_stale_fd(
    monkeypatch
):
    first_read, first_write = os.pipe()
    second_read, second_write = os.pipe()
    real_close = os.close
    raised = False

    def close_then_report_error(fd):
        nonlocal raised
        real_close(fd)
        if fd == first_read and not raised:
            raised = True
            raise OSError("simulated late proof-FD close error")

    monkeypatch.setattr(os, "close", close_then_report_error)
    handle = SimpleNamespace(cgroup_proof_fds={
        "cgroup.events": (first_read, 10, 11),
        "cgroup.procs": (second_read, 10, 12),
        # Defend against duplicate references to the same descriptor.
        "duplicate": (second_read, 10, 12),
    })

    errors = SystemdTcbController._close_cgroup_proof_files(handle)

    assert handle.cgroup_proof_fds == {}
    assert len(errors) == 1
    assert "late proof-FD close error" in errors[0]
    with pytest.raises(OSError):
        os.fstat(first_read)
    with pytest.raises(OSError):
        os.fstat(second_read)
    replacement_fd = os.open("/dev/null", os.O_RDONLY)
    try:
        # There must be no retained mapping that can close this reused number.
        assert replacement_fd in (first_read, second_read)
        assert SystemdTcbController._close_cgroup_proof_files(handle) == ()
        os.fstat(replacement_fd)
    finally:
        real_close(replacement_fd)
        for fd in (first_write, second_write, first_read, second_read):
            try:
                real_close(fd)
            except OSError:
                pass


def test_controller_close_attempts_all_fds_and_retains_uncertain_pending_pin(monkeypatch):
    run_id = "run-" + "e" * 24
    launcher_read, launcher_write = os.pipe()
    key_read, key_write = os.pipe()
    real_close = os.close
    calls = []

    class UncertainUnitPin:
        _closed = False

        def close(self):
            calls.append("unit")
            raise OSError("unit connection close remains uncertain")

    unit_pin = UncertainUnitPin()
    controller = object.__new__(SystemdTcbController)
    controller._runs = {}
    controller._pending_unit_pins = {run_id: unit_pin}
    controller.launcher_fd = launcher_read
    controller.private_key_fd = key_read

    def close_then_report_launcher_error(fd):
        calls.append(fd)
        real_close(fd)
        if fd == launcher_read:
            raise OSError("late launcher close error")

    monkeypatch.setattr(os, "close", close_then_report_launcher_error)
    try:
        with pytest.raises(RuntimeError, match="shutdown resource cleanup"):
            controller.close()

        assert calls == ["unit", launcher_read, key_read]
        assert controller.launcher_fd == -1
        assert controller.private_key_fd == -1
        assert controller._pending_unit_pins == {run_id: unit_pin}
        with pytest.raises(OSError):
            os.fstat(launcher_read)
        with pytest.raises(OSError):
            os.fstat(key_read)
    finally:
        os.close = real_close
        for fd in (launcher_write, key_write, launcher_read, key_read):
            try:
                real_close(fd)
            except OSError:
                pass
