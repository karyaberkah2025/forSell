from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from sandbox.tcb_state_wal import JournalHead, StopRecoveryJournal
from sandbox.tcb_stop_recovery import StopRecoveryBlocked, StopRecoveryCoordinator


class MemoryAnchor:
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


class FakeUnitPin:
    def __init__(self, *, stop_result="done", sender=":1.0", post=None, error=None):
        self.systemd_owner = ":1.0"
        self.last_job_path = None
        self.last_job_removed = None
        self.stop_result = stop_result
        self.sender = sender
        self.error = error
        self.closed = False
        self.before = {
            "InvocationID": "b" * 32,
            "ControlGroup": "/system.slice/frontier-run@run-" + "a" * 24 + ".service",
            "ActiveState": "active",
            "SubState": "running",
            "Restart": "no",
            "NRestarts": "0",
            "Result": "success",
        }
        self.after = post or {
            "InvocationID": "",
            "ControlGroup": "",
            "ActiveState": "inactive",
            "SubState": "dead",
            "Restart": "no",
            "NRestarts": "0",
            "Result": "signal",
        }
        self.read_count = 0
        self.interfaces_seen = []

    def read_properties(self, _names, interfaces=None):
        self.read_count += 1
        self.interfaces_seen.append(dict(interfaces or {}))
        return self.before if self.read_count == 1 else self.after

    def stop_and_wait(self, timeout=None):
        if self.error is not None:
            raise self.error
        self.last_job_path = "/org/freedesktop/systemd1/job/7"
        self.last_job_removed = {
            "sender": self.sender,
            "job_path": self.last_job_path,
            "unit_name": self.before["ControlGroup"].split("/")[-1],
            "result": self.stop_result,
        }
        return self.stop_result

    def close(self):
        self.closed = True


def make_identity():
    return SimpleNamespace(
        run_id="run-" + "a" * 24,
        unit_name="frontier-run@run-" + "a" * 24 + ".service",
        invocation_id="b" * 32,
        control_group="/system.slice/frontier-run@run-" + "a" * 24 + ".service",
        cgroup_dev=11,
        cgroup_ino=22,
        delegated_parent="/system.slice",
        parent_dev=33,
        parent_ino=44,
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        enrollment_record_digest="e" * 64,
    )


def setup(
    tmp_path, *, pin=None, cgroup=None, path_state="same", loaded=True,
    cgroup_terminator=None, cgroup_reader=None,
):
    identity = make_identity()
    anchor = MemoryAnchor()
    journal = StopRecoveryJournal(
        tmp_path,
        identity.run_id,
        uid=os.getuid(),
        gid=os.getgid(),
        anchor=anchor,
    )
    pin = pin or FakeUnitPin()
    boot_id = "11111111-2222-3333-4444-555555555555"
    start_body = {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": identity.run_id,
        "unit_name": identity.unit_name,
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "boot_id": boot_id,
        "policy_digest": identity.policy_digest,
        "payload_digest": identity.payload_digest,
        "operation_capability_hashes": {
            "verify_prelaunch": "1" * 64,
            "finalize": "2" * 64,
            "abort": "3" * 64,
        },
        "backend_owner": {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "gid": os.getgid(),
            "process_start_time": "456",
            "boot_id": boot_id,
        },
    }
    journal.append("RUN_START_INTENT", start_body)
    journal.append("START_JOB_DONE", {
        "sender": pin.systemd_owner,
        "job_path": "/org/freedesktop/systemd1/job/42",
        "unit_name": identity.unit_name,
        "result": "done",
    })
    snapshot = cgroup or {
        "state": "empty",
        "populated": 0,
        "procs_empty": True,
        "pids_current": 0,
        "oom_kill_count": 0,
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
    }
    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=lambda *_args, **_kwargs: pin,
        cgroup_reader=cgroup_reader or (lambda: snapshot),
        path_reader=lambda: path_state,
        cgroup_terminator=cgroup_terminator,
        unit_is_loaded=lambda _unit: not loaded,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
        sleep=lambda _seconds: None,
    )
    return identity, journal, pin, coordinator


def test_stop_recovery_normalizes_dbus_invocation_id_byte_array():
    pin = FakeUnitPin()
    pin.before["InvocationID"] = bytes.fromhex("bb" * 16)
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] == "b" * 32


def test_stop_recovery_rejects_malformed_dbus_invocation_id():
    pin = FakeUnitPin()
    pin.before["InvocationID"] = b"short"
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] is None


def test_stop_recovery_rejects_zero_invocation_id_values():
    pin = FakeUnitPin()
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)
    pin.before["InvocationID"] = bytes(16)
    properties = coordinator._read_properties(pin)
    assert properties["InvocationID"] is None


def test_stop_recovery_blocks_empty_enrolled_invocation_id(tmp_path):
    identity, _journal, pin, coordinator = setup(tmp_path)
    identity.invocation_id = ""
    with pytest.raises(StopRecoveryBlocked, match="enrolled InvocationID"):
        coordinator.execute()
    assert pin.read_count == 0


def test_stop_recovery_reads_invocation_id_from_unit_interface(tmp_path):
    pin = FakeUnitPin()
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] == "b" * 32
    assert pin.interfaces_seen == [{
        "ControlGroup": "org.freedesktop.systemd1.Service",
        "Restart": "org.freedesktop.systemd1.Service",
        "NRestarts": "org.freedesktop.systemd1.Service",
        "Result": "org.freedesktop.systemd1.Service",
    }]


def test_stop_done_and_direct_empty_are_durably_anchored(tmp_path):
    _identity, journal, _pin, coordinator = setup(tmp_path)
    result = coordinator.execute()
    assert result.mode == "DIRECT"
    assert result.job_result == "done"
    assert result.pre_stop_n_restarts == 0
    assert result.wal_sequence == 6
    assert [entry.event for entry in journal.verify()[1]] == [
        "RUN_START_INTENT",
        "START_JOB_DONE",
        "STOP_INTENT",
        "STOP_JOB_DONE",
        "POST_STOP_PROPERTIES",
        "CLEANUP_VERIFIED",
    ]


def test_empty_invocation_id_is_accepted_only_with_anchored_cleanup(tmp_path):
    post = {
        "InvocationID": "",
        "ControlGroup": "",
        "ActiveState": "inactive",
        "SubState": "dead",
        "Restart": "no",
        "NRestarts": "0",
        "Result": "signal",
    }
    _identity, _journal, _pin, coordinator = setup(tmp_path, pin=FakeUnitPin(post=post))
    assert coordinator.execute().mode == "DIRECT"


def test_populated_cgroup_after_stop_remains_blocked(tmp_path):
    snapshot = {
        "state": "populated",
        "populated": 1,
        "procs_empty": False,
        "pids_current": 1,
        "oom_kill_count": 0,
        "root_dev": 11,
        "root_ino": 22,
        "parent_dev": 33,
        "parent_ino": 44,
    }
    _identity, journal, _pin, coordinator = setup(tmp_path, cgroup=snapshot)
    with pytest.raises(StopRecoveryBlocked, match="timed out"):
        coordinator.execute()
    assert _pin.closed is False
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" in events
    assert "POST_STOP_PROPERTIES" in events
    assert "CLEANUP_VERIFIED" not in events


def test_delegated_subtree_is_killed_after_stop_and_before_empty_proof(tmp_path):
    events = []
    snapshot = {
        "state": "populated", "populated": 1, "procs_empty": False,
        "pids_current": 1, "oom_kill_count": 0,
        "root_dev": 11, "root_ino": 22, "parent_dev": 33, "parent_ino": 44,
    }
    pin = FakeUnitPin()
    original_stop = pin.stop_and_wait

    def stop_and_wait(*, timeout=None):
        events.append("stop")
        return original_stop(timeout=timeout)

    pin.stop_and_wait = stop_and_wait

    def terminate():
        events.append("cgroup.kill")
        snapshot.update({
            "state": "empty", "populated": 0, "procs_empty": True,
            "pids_current": 0,
        })

    def read_snapshot():
        events.append("snapshot")
        return dict(snapshot)

    _identity, _journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=snapshot,
        cgroup_reader=read_snapshot,
        cgroup_terminator=terminate,
    )
    result = coordinator.execute()

    assert result.mode == "DIRECT"
    assert events.index("stop") < events.index("cgroup.kill") < events.index("snapshot")


def test_delegated_termination_failure_blocks_and_preserves_stop_pin(tmp_path):
    events = []
    snapshot = {
        "state": "populated", "populated": 1, "procs_empty": False,
        "pids_current": 1, "oom_kill_count": 0,
        "root_dev": 11, "root_ino": 22, "parent_dev": 33, "parent_ino": 44,
    }

    def deny_termination():
        events.append("cgroup.kill")
        raise PermissionError("delegated cgroup is read-only")

    _identity, journal, pin, coordinator = setup(
        tmp_path, cgroup=snapshot, cgroup_terminator=deny_termination,
    )
    with pytest.raises(StopRecoveryBlocked, match="delegated cgroup termination"):
        coordinator.execute()

    assert events == ["cgroup.kill"]
    assert pin.closed is False
    assert journal.verify()[1][-1].event == "POST_STOP_PROPERTIES"
    pin.close()


def test_wrong_sender_never_creates_stop_job_done(tmp_path):
    _identity, journal, _pin, coordinator = setup(
        tmp_path, pin=FakeUnitPin(sender=":1.99")
    )
    with pytest.raises(StopRecoveryBlocked, match="not positively observed"):
        coordinator.execute()
    assert _pin.closed is False
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" not in events
    assert "STOP_JOB_FAILED" in events
    assert "CLEANUP_VERIFIED" not in events


def test_non_done_systemd_result_never_creates_cleanup(tmp_path):
    termination_calls = []
    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=FakeUnitPin(stop_result="timeout"),
        cgroup_terminator=lambda: termination_calls.append("called"),
    )
    with pytest.raises(StopRecoveryBlocked, match="not positively observed"):
        coordinator.execute()
    assert _pin.closed is False
    assert termination_calls == []
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" not in events
    assert "CLEANUP_VERIFIED" not in events


def test_timeout_can_be_retried_without_losing_prior_wal(tmp_path):
    pin = FakeUnitPin(error=TimeoutError("reply lost"))
    _identity, journal, _pin, coordinator = setup(tmp_path, pin=pin)
    with pytest.raises(StopRecoveryBlocked):
        coordinator.execute()
    assert pin.closed is False
    assert journal.verify()[1][-1].event == "STOP_JOB_FAILED"
    pin.close()

    retry_pin = FakeUnitPin()
    _identity, _journal, _pin, retry = setup_existing(
        tmp_path, journal, retry_pin
    )
    result = retry.execute()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_RETRY_INTENT" in events
    assert events[-1] == "CLEANUP_VERIFIED"
    assert result.mode == "DIRECT"


def setup_existing(tmp_path, journal, pin):
    identity = make_identity()
    start_body = dict(journal.run_start_intent().body)
    snapshot = {
        "state": "empty",
        "populated": 0,
        "procs_empty": True,
        "pids_current": 0,
        "oom_kill_count": 0,
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
    }
    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=lambda *_args, **_kwargs: pin,
        cgroup_reader=lambda: snapshot,
        path_reader=lambda: "same",
        unit_is_loaded=lambda _unit: True,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
        sleep=lambda _seconds: None,
    )
    return identity, journal, pin, coordinator


def test_missing_oom_counter_blocks_cleanup_and_preserves_unit_pin(tmp_path):
    snapshot = {
        "state": "empty", "populated": 0, "procs_empty": True,
        "pids_current": 0, "oom_kill_count": None,
        "root_dev": 11, "root_ino": 22, "parent_dev": 33, "parent_ino": 44,
    }
    _identity, journal, pin, coordinator = setup(tmp_path, cgroup=snapshot)
    with pytest.raises(StopRecoveryBlocked, match="OOM counter"):
        coordinator.execute()
    assert pin.closed is False
    pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-1] == "POST_STOP_PROPERTIES"
    assert "CLEANUP_VERIFIED" not in events


@pytest.mark.parametrize("legacy_oom_count", [None, 0])
def test_unit_gc_recovery_requires_saved_stop_and_poststop_wal(tmp_path, legacy_oom_count):
    identity, journal, pin, _coordinator = setup(
        tmp_path,
        cgroup={
            "state": "dead", "populated": None, "procs_empty": None,
            "pids_current": None, "oom_kill_count": 0,
            "root_dev": 11, "root_ino": 22,
            "parent_dev": 33, "parent_ino": 44,
        },
        path_state="absent",
        loaded=False,
    )
    start_body = dict(journal.run_start_intent().body)
    stop_body = {
        "run_id": identity.run_id,
        "unit_name": identity.unit_name,
        "invocation_id": identity.invocation_id,
        "control_group": identity.control_group,
        "cgroup_dev": identity.cgroup_dev,
        "cgroup_ino": identity.cgroup_ino,
        "parent_path": identity.delegated_parent,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
        "policy_digest": identity.policy_digest,
        "payload_digest": identity.payload_digest,
        "enrollment_record_digest": identity.enrollment_record_digest,
        "n_restarts": 0,
        "run_start_intent": start_body,
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "oom_kill_count_before": 0,
    }
    journal.append("STOP_INTENT", stop_body)
    job = {
        "sender": ":1.0",
        "job_path": "/org/freedesktop/systemd1/job/7",
        "unit_name": identity.unit_name,
        "result": "done",
    }
    journal.append("STOP_JOB_DONE", job)
    post = {
        "InvocationID": "",
        "ControlGroup": "",
        "ActiveState": "inactive",
        "SubState": "dead",
        "Restart": "no",
        "NRestarts": "0",
        "Result": "signal",
    }
    journal.append("POST_STOP_PROPERTIES", {
        "job_path": job["job_path"],
        "pre_stop_n_restarts": 0,
        "stable": True,
        "properties": post,
    })
    journal.append("CLEANUP_VERIFIED", {
        "mode": "VERIFIED_GC",
        "cgroup_state": "dead",
        "path_state": "absent",
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
        "job_path": job["job_path"],
        "oom_kill_count": legacy_oom_count,
    })

    def must_not_create_pin(*_args, **_kwargs):
        raise AssertionError("GC recovery must not create a new UnitPin")

    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=must_not_create_pin,
        cgroup_reader=lambda: {
            "state": "dead", "populated": None, "procs_empty": None,
            "pids_current": None, "oom_kill_count": None,
            "root_dev": 11, "root_ino": 22,
            "parent_dev": 33, "parent_ino": 44,
        },
        path_reader=lambda: "absent",
        unit_is_loaded=lambda _unit: False,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
    )
    result = coordinator.execute()
    assert result.mode == "VERIFIED_GC"
    assert result.unit_pin is None
    assert result.cgroup_snapshot["oom_kill_count"] is None
    assert journal.verify()[1][-1].event == "UNIT_GC_VERIFIED"



def test_blocked_stop_returns_the_live_unit_pin_to_its_controller(tmp_path):
    pin = FakeUnitPin(error=TimeoutError("method reply lost"))
    _identity, _journal, _pin, coordinator = setup(tmp_path, pin=pin)
    with pytest.raises(StopRecoveryBlocked) as captured:
        coordinator.execute()
    assert captured.value.unit_pin is pin
    assert pin.closed is False
    pin.close()
