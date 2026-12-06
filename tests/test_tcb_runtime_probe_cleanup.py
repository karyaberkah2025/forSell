from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from ci.tcb_runtime_deployment_probe import _register_owned_path, _remove_owned_path, _termination_mode_is_closed


def test_cleanup_never_removes_a_path_not_created_by_the_probe(tmp_path: Path):
    protected = tmp_path / "preexisting"
    protected.mkdir()
    sentinel = protected / "keep.txt"
    sentinel.write_text("do not delete", encoding="utf-8")
    errors: list[str] = []

    _remove_owned_path(protected, {}, errors)

    assert sentinel.read_text(encoding="utf-8") == "do not delete"
    assert protected.is_dir()
    assert errors == []


def test_cleanup_removes_only_owned_real_directory(tmp_path: Path):
    owned = tmp_path / "owned"
    owned.mkdir()
    (owned / "payload.txt").write_text("temporary", encoding="utf-8")
    errors: list[str] = []
    owned_paths = {}
    _register_owned_path(owned, owned_paths)

    _remove_owned_path(owned, owned_paths, errors)

    assert not owned.exists()
    assert owned not in owned_paths
    assert errors == []


def test_cleanup_refuses_symlink_replacement_without_touching_target(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    sentinel = target / "keep.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    owned = tmp_path / "owned-link"
    owned.mkdir()
    errors: list[str] = []
    owned_paths = {}
    _register_owned_path(owned, owned_paths)

    moved = tmp_path / "original-owned"
    owned.rename(moved)
    owned.symlink_to(target, target_is_directory=True)
    _remove_owned_path(owned, owned_paths, errors)

    assert owned.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    assert errors and "symlink" in errors[0]



def _closed_observation(mode: str) -> dict:
    base = {
        "systemd_job_result": "done",
        "systemd_job_path": "/org/freedesktop/systemd1/job/77",
        "systemd_job_unit": "frontier-run@run-" + "a" * 24 + ".service",
        "systemd_job_sender": ":1.42",
        "systemd_manager_owner": ":1.42",
        "cgroup_root_identity_verified": True,
        "subtree_removal_evidence_verified": True,
        "process_enumeration_complete": True,
        "process_set_empty": True,
        "resource_policy_verified": True,
        "confinement_policy_preserved": True,
        "enrollment_record_verified": True,
        "observer_authoritative": True,
        "tcb_authority_present": True,
        "subtree_kill_requested": True,
        "active_state": "inactive",
        "sub_state": "dead",
        "cgroup_type": "domain",
        "dac_containment_verified": True,
        "restart_policy": "no",
        "n_restarts": 0,
        "unit_result": "signal",
        "oom_kill_count": 0,
        "unit_name": "frontier-run@run-" + "a" * 24 + ".service",
        "control_group": "/system.slice/frontier-run@run-" + "a" * 24 + ".service",
        "invocation_id": "c" * 32,
        "invocation_id_read_status": "PRESENT",
        "unit_name_single_use": True,
        "pre_stop_wal_sealed": True,
        "unit_lease_sha256": "a" * 64,
        "pre_stop_wal_sha256": "b" * 64,
        "termination_mode": mode,
    }
    if mode == "DIRECT":
        base.update({
            "unit_loaded": True,
            "unit_gc_verified": False,
            "invocation_id": "c" * 32,
            "invocation_id_current": "c" * 32,
            "control_group": "/system.slice/frontier-run@run-" + "a" * 24 + ".service",
            "control_group_current": "/system.slice/frontier-run@run-" + "a" * 24 + ".service",
            "cgroup_fd_state": "empty",
            "cgroup_procs_empty": True,
            "pids_current": 0,
            "cgroup_children_empty": True,
            "cgroup_path_state": "same_ino",
            "populated": False,
            "cgroup_root_removed": False,
        })
    else:
        base.update({
            "unit_loaded": False,
            "unit_gc_verified": True,
            "invocation_id": "c" * 32,
            "invocation_id_current": "",
            "invocation_id_read_status": "UNIT_GONE",
            "control_group": "/system.slice/frontier-run@run-" + "a" * 24 + ".service",
            "control_group_current": "",
            "cgroup_fd_state": "dead",
            "cgroup_procs_empty": None,
            "pids_current": None,
            "cgroup_path_state": "absent",
            "populated": None,
            "cgroup_root_removed": True,
        })
    return base


def test_post_stop_contract_accepts_direct_pinned_cgroup_empty_proof():
    observation = _closed_observation("DIRECT")
    assert _termination_mode_is_closed(observation) is True


def test_post_stop_contract_accepts_verified_gc_only_with_single_use_wal():
    observation = _closed_observation("VERIFIED_GC")
    assert _termination_mode_is_closed(observation) is True
    observation["unit_name_single_use"] = False
    assert _termination_mode_is_closed(observation) is False
    observation["unit_name_single_use"] = True
    observation["pre_stop_wal_sealed"] = False
    assert _termination_mode_is_closed(observation) is False


def test_post_stop_contract_rejects_contradictory_direct_cgroup_counters():
    observation = _closed_observation("DIRECT")
    observation["cgroup_procs_empty"] = False
    observation["pids_current"] = 1
    assert _termination_mode_is_closed(observation) is False


def test_post_stop_contract_rejects_direct_empty_counters_with_child_cgroup():
    observation = _closed_observation("DIRECT")
    observation["cgroup_children_empty"] = False
    assert _termination_mode_is_closed(observation) is False


def test_post_stop_contract_rejects_direct_missing_child_cgroup_evidence():
    observation = _closed_observation("DIRECT")
    observation.pop("cgroup_children_empty")
    assert _termination_mode_is_closed(observation) is False


def test_post_stop_contract_accepts_expected_absent_invocation_only_with_direct_proof():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = ""
    observation["invocation_id_read_status"] = "EMPTY"
    assert _termination_mode_is_closed(observation) is True

    observation["cgroup_children_empty"] = False
    assert _termination_mode_is_closed(observation) is False



def test_post_stop_contract_blocks_invocation_read_transport_failure():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = ""
    observation["invocation_id_read_status"] = "UNAVAILABLE"
    assert _termination_mode_is_closed(observation) is False


def test_post_stop_contract_blocks_unrecorded_invocation_absence():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = ""
    observation.pop("invocation_id_read_status")
    assert _termination_mode_is_closed(observation) is False

def test_post_stop_contract_rejects_nonmatching_invocation_even_with_empty_cgroup():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = "d" * 32
    assert _termination_mode_is_closed(observation) is False



def test_cleanup_refuses_a_replacement_real_directory_with_different_inode(tmp_path: Path):
    owned = tmp_path / "owned"
    owned.mkdir()
    _replacement_owner = {}
    _register_owned_path(owned, _replacement_owner)
    expected = _replacement_owner[owned]

    moved = tmp_path / "original-owned"
    owned.rename(moved)
    owned.mkdir()
    sentinel = owned / "do-not-delete.txt"
    sentinel.write_text("unowned replacement", encoding="utf-8")

    errors: list[str] = []
    _remove_owned_path(owned, _replacement_owner, errors)

    assert sentinel.read_text(encoding="utf-8") == "unowned replacement"
    assert owned.is_dir()
    assert owned not in _replacement_owner
    assert expected.object_fd == -1 and expected.parent_fd == -1
    assert errors and "entry no longer names" in errors[0]



def test_account_cleanup_refuses_same_name_with_replaced_uid_or_marker(monkeypatch):
    import pytest
    import ci.tcb_runtime_deployment_probe as probe

    calls = []
    marker = "FRONTIER_TCB_PROBE_" + "a" * 32

    def fake_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(
                returncode=0,
                stdout=f"frontier-worker:x:62099:62099:{marker}:/nonexistent:/usr/sbin/nologin\n",
            )
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=2, stdout="")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", fake_run)
    with pytest.raises(RuntimeError, match="UID/GID/owner marker"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] == "userdel" for call in calls)

    calls.clear()
    def wrong_marker_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(
                returncode=0,
                stdout="frontier-worker:x:62001:62001:FRONTIER_TCB_PROBE:" + "b" * 32 + ":/nonexistent:/usr/sbin/nologin\n",
            )
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=2, stdout="")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", wrong_marker_run)
    with pytest.raises(RuntimeError, match="UID/GID/owner marker"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] == "userdel" for call in calls)


def test_account_cleanup_fails_when_user_is_absent_but_group_remains(monkeypatch):
    import pytest
    import ci.tcb_runtime_deployment_probe as probe

    calls = []
    marker = "FRONTIER_TCB_PROBE_" + "c" * 32

    def fake_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(returncode=2, stdout="")
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=0, stdout="frontier-worker:x:62001:\n")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", fake_run)
    with pytest.raises(RuntimeError, match="same-name primary group remains"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] in {"userdel", "groupdel"} for call in calls)


def test_post_stop_contract_rejects_direct_state_or_restart_drift():
    for key, value in (("active_state", "active"), ("sub_state", "running"),
                       ("restart_policy", "always"), ("n_restarts", 1),
                       ("dac_containment_verified", False), ("oom_kill_count", None)):
        observation = _closed_observation("DIRECT")
        observation[key] = value
        assert _termination_mode_is_closed(observation) is False, key


def test_cleanup_refuses_parent_owner_change_when_root_can_chown(tmp_path: Path):
    import os
    import pytest

    if os.geteuid() != 0:
        pytest.skip("requires root to adversarially change pinned parent ownership")

    owned = tmp_path / "owned"
    owned.mkdir()
    sentinel = owned / "must-survive.txt"
    sentinel.write_text("preserve-on-parent-owner-drift", encoding="utf-8")
    registry = {}
    _register_owned_path(owned, registry)
    parent = tmp_path
    before = os.stat(parent, follow_symlinks=False)
    try:
        os.chown(parent, 65534, before.st_gid)
        changed = os.stat(parent, follow_symlinks=False)
        assert changed.st_uid == 65534, "root ownership mutation did not take effect"
        assert changed.st_gid == before.st_gid
        assert (changed.st_dev, changed.st_ino) == (before.st_dev, before.st_ino)

        pinned_entry = registry[owned]
        pinned_object_fd = pinned_entry.object_fd
        pinned_parent_fd = pinned_entry.parent_fd
        errors: list[str] = []
        _remove_owned_path(owned, registry, errors)

        after_refusal = os.stat(parent, follow_symlinks=False)
        assert after_refusal.st_uid == 65534
        assert owned.is_dir(), "cleanup removed the path after parent-owner drift"
        assert sentinel.read_text(encoding="utf-8") == "preserve-on-parent-owner-drift"
        assert errors and "parent directory identity/permissions changed" in errors[0]
        # Refusal preserves the untrusted path but disposes the registry entry
        # and closes both pins, avoiding descriptor leaks on fail-closed exit.
        assert owned not in registry, "refused cleanup retained a stale ownership registry entry"
        assert pinned_object_fd > 2 and pinned_parent_fd > 2
        assert pinned_entry.object_fd == -1 and pinned_entry.parent_fd == -1
    finally:
        try:
            os.chown(parent, before.st_uid, before.st_gid)
            restored = os.stat(parent, follow_symlinks=False)
            assert restored.st_uid == before.st_uid, "parent UID restoration did not read back"
            assert restored.st_gid == before.st_gid, "parent GID restoration did not read back"
            assert (restored.st_dev, restored.st_ino) == (before.st_dev, before.st_ino)
        finally:
            # The refused entry retains open descriptors; close them even if
            # owner restoration itself fails.
            entry = registry.pop(owned, None)
            if entry is not None:
                entry.close()
