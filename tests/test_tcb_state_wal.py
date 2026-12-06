from __future__ import annotations

import json
import os

import pytest

from sandbox.tcb_state_wal import JournalHead, JournalIntegrityError, StopRecoveryJournal


class MemoryAnchor:
    """Test double only; not a production monotonic anchor."""

    def __init__(self):
        self.heads = {}
        self.fail_next_cas = False

    def read_head(self, run_id):
        return self.heads.get(run_id, JournalHead())

    def compare_and_swap(self, run_id, expected, replacement):
        if self.fail_next_cas:
            self.fail_next_cas = False
            return False
        if self.read_head(run_id) != expected:
            return False
        if replacement.sequence != expected.sequence + 1:
            return False
        self.heads[run_id] = replacement
        return True


def journal(tmp_path):
    return StopRecoveryJournal(
        tmp_path,
        "run-" + "a" * 24,
        uid=os.getuid(),
        gid=os.getgid(),
        anchor=MemoryAnchor(),
    )


def append_start_intent(j):
    run_id = j.run_id
    j.append("RUN_START_INTENT", {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": run_id,
        "unit_name": f"frontier-run@{run_id}.service",
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "policy_digest": "1" * 64,
        "payload_digest": "2" * 64,
        "operation_capability_hashes": {
            "verify_prelaunch": "3" * 64,
            "finalize": "4" * 64,
            "abort": "5" * 64,
        },
        "backend_owner": {
            "pid": 123,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "456",
            "boot_id": "11111111-2222-3333-4444-555555555555",
        },
    })
    j.append("START_JOB_DONE", {
        "sender": ":1.42",
        "job_path": "/org/freedesktop/systemd1/job/42",
        "unit_name": f"frontier-run@{run_id}.service",
        "result": "done",
    })


def stop_intent_body(j):
    run_id = j.run_id
    unit = f"frontier-run@{run_id}.service"
    start = dict(j.run_start_intent().body)
    return {
        "run_id": run_id,
        "unit_name": unit,
        "invocation_id": "b" * 32,
        "control_group": f"/system.slice/{unit}",
        "cgroup_dev": 12,
        "cgroup_ino": 34,
        "parent_path": "/system.slice",
        "parent_dev": 56,
        "parent_ino": 78,
        "policy_digest": "1" * 64,
        "payload_digest": "2" * 64,
        "enrollment_record_digest": "3" * 64,
        "n_restarts": 0,
        "run_start_intent": start,
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "oom_kill_count_before": 0,
    }


def stop_job_body(j):
    return {
        "sender": ":1.42",
        "job_path": "/org/freedesktop/systemd1/job/77",
        "unit_name": f"frontier-run@{j.run_id}.service",
        "result": "done",
    }


def post_stop_body(j):
    return {
        "job_path": "/org/freedesktop/systemd1/job/77",
        "pre_stop_n_restarts": 0,
        "stable": True,
        "properties": {
            "InvocationID": "",
            "ControlGroup": "",
            "ActiveState": "inactive",
            "SubState": "dead",
            "Restart": "no",
            "NRestarts": "0",
            "Result": "signal",
        },
    }


def direct_cleanup_body(j):
    return {
        "mode": "DIRECT",
        "cgroup_state": "empty",
        "path_state": "absent",
        "populated": 0,
        "procs_empty": True,
        "pids_current": 0,
        "root_dev": 12,
        "root_ino": 34,
        "parent_dev": 56,
        "parent_ino": 78,
        "job_path": "/org/freedesktop/systemd1/job/77",
        "oom_kill_count": 0,
    }


def append_stop_prefix(j):
    append_start_intent(j)
    j.append("STOP_INTENT", stop_intent_body(j))


def test_wal_records_stop_intent_retry_done_and_gc(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_RETRY_INTENT", {
        "attempt_after_sequence": 3,
        "reason": "recovery_or_retry",
    })
    j.append("STOP_JOB_DONE", stop_job_body(j))
    j.append("POST_STOP_PROPERTIES", post_stop_body(j))
    j.append("CLEANUP_VERIFIED", direct_cleanup_body(j))
    j.append("UNIT_GC_VERIFIED", {
        "unit_name": f"frontier-run@{j.run_id}.service",
        "nosuchunit": True,
        "job_path": "/org/freedesktop/systemd1/job/77",
    })

    head, entries = j.verify()
    assert head.sequence == 8
    assert [entry.event for entry in entries] == [
        "RUN_START_INTENT", "START_JOB_DONE", "STOP_INTENT",
        "STOP_RETRY_INTENT", "STOP_JOB_DONE", "POST_STOP_PROPERTIES",
        "CLEANUP_VERIFIED", "UNIT_GC_VERIFIED",
    ]
    assert j.is_stop_job_done() is True
    assert j.is_terminal() is True


def test_missing_external_anchor_fails_closed(tmp_path):
    with pytest.raises(JournalIntegrityError, match="not configured"):
        StopRecoveryJournal(
            tmp_path, "run-" + "a" * 24,
            uid=os.getuid(), gid=os.getgid(), anchor=None,
        )


def test_unanchored_tail_after_anchor_cas_failure_is_detected(tmp_path):
    run_id = "run-" + "a" * 24
    anchor = MemoryAnchor()
    j = StopRecoveryJournal(tmp_path, run_id, uid=os.getuid(), gid=os.getgid(), anchor=anchor)
    append_start_intent(j)
    anchor.fail_next_cas = True
    with pytest.raises(JournalIntegrityError, match="compare-and-swap failed"):
        j.append("STOP_INTENT", stop_intent_body(j))
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.verify()


def test_truncated_tail_is_detected_by_independent_head(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    tail = tmp_path / (j.run_id + ".stop-wal.00000004.json")
    tail.unlink()
    with pytest.raises(JournalIntegrityError, match="missing or unreadable"):
        j.verify()


def test_modified_record_is_detected(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    path = tmp_path / (j.run_id + ".stop-wal.00000004.json")
    data = json.loads(path.read_text())
    data["record"]["body"]["sender"] = ":1.99"
    path.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))
    with pytest.raises(JournalIntegrityError, match="tampered"):
        j.verify()


def test_illegal_state_transition_and_duplicate_intent_are_rejected(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    with pytest.raises(JournalIntegrityError, match="illegal WAL transition"):
        j.append("CLEANUP_VERIFIED", direct_cleanup_body(j))
    with pytest.raises(JournalIntegrityError, match="illegal WAL transition"):
        j.append("STOP_INTENT", stop_intent_body(j))


def test_unanchored_replayed_sequence_is_rejected(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    orphan = tmp_path / (j.run_id + ".stop-wal.00000004.json")
    orphan.write_text("attacker-controlled-replay")
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.append("STOP_JOB_DONE", stop_job_body(j))


def test_journal_rejects_symlinked_record(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    path = tmp_path / (j.run_id + ".stop-wal.00000004.json")
    original = path.read_bytes()
    path.unlink()
    target = tmp_path / "external-record.json"
    target.write_bytes(original)
    path.symlink_to(target)
    with pytest.raises(JournalIntegrityError, match="missing or unreadable"):
        j.verify()


def test_anchor_rollback_with_existing_tail_is_detected(tmp_path):
    run_id = "run-" + "a" * 24
    anchor = MemoryAnchor()
    j = StopRecoveryJournal(tmp_path, run_id, uid=os.getuid(), gid=os.getgid(), anchor=anchor)
    append_stop_prefix(j)
    first_stop = anchor.read_head(run_id)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    anchor.heads[run_id] = first_stop
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.verify()


def test_wal_rejects_stop_intent_without_run_start_intent(tmp_path):
    j = journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="STOP_INTENT"):
        j.append("STOP_INTENT", {})


def test_wal_rejects_all_zero_invocation_id_in_stop_intent(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    malformed = stop_intent_body(j)
    malformed["invocation_id"] = "0" * 32
    with pytest.raises(JournalIntegrityError, match="STOP_INTENT"):
        j.append("STOP_INTENT", malformed)
    assert j.verify()[0].sequence == 2


def test_run_start_intent_must_bind_canonical_run_and_nonce(tmp_path):
    j = journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="RUN_START_INTENT body"):
        j.append("RUN_START_INTENT", {
            "schema": "frontier-tcb-run-start-intent-v1",
            "run_id": j.run_id,
            "unit_name": "attacker.service",
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
        })


def test_only_done_job_can_reach_cleanup_transition(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_FAILED", {
        "error_type": "TimeoutError",
        "error": "StopUnit reply was not received",
    })
    j.append("STOP_RETRY_INTENT", {
        "attempt_after_sequence": 4,
        "reason": "recovery_or_retry",
    })
    j.append("STOP_JOB_DONE", stop_job_body(j))
    j.append("POST_STOP_PROPERTIES", post_stop_body(j))
    j.append("CLEANUP_VERIFIED", direct_cleanup_body(j))
    assert j.verify()[1][-1].event == "CLEANUP_VERIFIED"


@pytest.mark.parametrize(
    "body",
    [
        {"sender": ":1.42", "job_path": "/org/freedesktop/systemd1/job/77",
         "unit_name": "frontier-run@run-" + "a" * 24 + ".service", "result": "timeout"},
        {"sender": ":1.99", "job_path": "/org/freedesktop/systemd1/job/77",
         "unit_name": "frontier-run@run-" + "a" * 24 + ".service", "result": "done"},
        {"sender": ":1.42", "job_path": "/org/freedesktop/systemd1/job/77",
         "unit_name": "attacker.service", "result": "done"},
    ],
)
def test_stop_job_done_rejects_failed_or_unbound_job_events(tmp_path, body):
    j = journal(tmp_path)
    append_stop_prefix(j)
    with pytest.raises(JournalIntegrityError, match="STOP_JOB_DONE"):
        j.append("STOP_JOB_DONE", body)


def test_cleanup_record_rejects_bool_counters_and_missing_inode(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    j.append("POST_STOP_PROPERTIES", post_stop_body(j))
    malformed = direct_cleanup_body(j)
    malformed["populated"] = False
    with pytest.raises(JournalIntegrityError, match="CLEANUP_VERIFIED"):
        j.append("CLEANUP_VERIFIED", malformed)


def test_retry_record_must_reference_current_anchored_sequence(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    with pytest.raises(JournalIntegrityError, match="STOP_RETRY_INTENT"):
        j.append("STOP_RETRY_INTENT", {
            "attempt_after_sequence": 2,
            "reason": "recovery_or_retry",
        })


def test_post_stop_snapshot_rejects_boolean_restart_counter(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    malformed = post_stop_body(j)
    malformed["properties"]["NRestarts"] = False
    with pytest.raises(JournalIntegrityError, match="POST_STOP_PROPERTIES"):
        j.append("POST_STOP_PROPERTIES", malformed)


def test_stop_intent_must_embed_exact_anchored_start_intent(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    malformed = stop_intent_body(j)
    malformed["run_start_intent"] = dict(malformed["run_start_intent"])
    malformed["run_start_intent"]["backend_owner"] = {
        "pid": 999,
        "uid": 1001,
        "gid": 1001,
        "process_start_time": "456",
        "boot_id": "11111111-2222-3333-4444-555555555555",
    }
    with pytest.raises(JournalIntegrityError, match="not linked"):
        j.append("STOP_INTENT", malformed)
    assert j.verify()[0].sequence == 2


def test_post_stop_properties_must_bind_exact_stop_job(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    malformed = post_stop_body(j)
    malformed["job_path"] = "/org/freedesktop/systemd1/job/78"
    with pytest.raises(JournalIntegrityError, match="does not match"):
        j.append("POST_STOP_PROPERTIES", malformed)
    assert j.verify()[0].sequence == 4


def test_cleanup_must_bind_inode_and_nonregressing_oom_counter(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    intent = stop_intent_body(j)
    intent["oom_kill_count_before"] = 5
    j.append("STOP_INTENT", intent)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    j.append("POST_STOP_PROPERTIES", post_stop_body(j))
    malformed = direct_cleanup_body(j)
    malformed["oom_kill_count"] = 4
    with pytest.raises(JournalIntegrityError, match="does not match enrolled"):
        j.append("CLEANUP_VERIFIED", malformed)
    assert j.verify()[0].sequence == 5


def test_unit_gc_must_bind_same_stop_job_as_cleanup(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    j.append("POST_STOP_PROPERTIES", post_stop_body(j))
    j.append("CLEANUP_VERIFIED", direct_cleanup_body(j))
    with pytest.raises(JournalIntegrityError, match="does not match the enrolled Stop job"):
        j.append("UNIT_GC_VERIFIED", {
            "unit_name": f"frontier-run@{j.run_id}.service",
            "nosuchunit": True,
            "job_path": "/org/freedesktop/systemd1/job/78",
        })
    assert j.verify()[0].sequence == 6


def test_start_intent_rejects_malformed_boot_uuid(tmp_path):
    j = journal(tmp_path)
    body = {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": j.run_id,
        "unit_name": f"frontier-run@{j.run_id}.service",
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "boot_id": "not-a-boot-id",
        "policy_digest": "1" * 64,
        "payload_digest": "2" * 64,
        "operation_capability_hashes": {
            "verify_prelaunch": "3" * 64,
            "finalize": "4" * 64,
            "abort": "5" * 64,
        },
        "backend_owner": {
            "pid": 123,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "456",
            "boot_id": "not-a-boot-id",
        },
    }
    with pytest.raises(JournalIntegrityError, match="RUN_START_INTENT"):
        j.append("RUN_START_INTENT", body)


def test_start_intent_rejects_backend_boot_identity_mismatch(tmp_path):
    j = journal(tmp_path)
    body = {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": j.run_id,
        "unit_name": f"frontier-run@{j.run_id}.service",
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "policy_digest": "1" * 64,
        "payload_digest": "2" * 64,
        "operation_capability_hashes": {
            "verify_prelaunch": "3" * 64,
            "finalize": "4" * 64,
            "abort": "5" * 64,
        },
        "backend_owner": {
            "pid": 123,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "456",
            "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        },
    }
    with pytest.raises(JournalIntegrityError, match="RUN_START_INTENT"):
        j.append("RUN_START_INTENT", body)


def test_stop_job_from_different_systemd_bus_owner_is_rejected(tmp_path):
    j = journal(tmp_path)
    append_stop_prefix(j)
    job = stop_job_body(j)
    job["sender"] = ":9.999"
    with pytest.raises(
        JournalIntegrityError,
        match="STOP_JOB_DONE sender differs from the anchored StartUnit systemd owner",
    ):
        j.append("STOP_JOB_DONE", job)
    assert j.verify()[0].sequence == 3


@pytest.mark.parametrize(
    ("property_name", "replacement"),
    [
        ("InvocationID", "c" * 32),
        ("ControlGroup", "/system.slice/frontier-run@run-" + "c" * 24 + ".service"),
    ],
)
def test_post_stop_properties_must_match_enrolled_invocation(
    tmp_path, property_name, replacement
):
    j = journal(tmp_path)
    append_stop_prefix(j)
    j.append("STOP_JOB_DONE", stop_job_body(j))
    malformed = post_stop_body(j)
    malformed["properties"][property_name] = replacement
    with pytest.raises(JournalIntegrityError, match="does not match"):
        j.append("POST_STOP_PROPERTIES", malformed)
    assert j.verify()[0].sequence == 4


def test_wal_rejects_duplicate_json_envelope_keys(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    path = tmp_path / (j.run_id + ".stop-wal.00000001.json")
    envelope = json.loads(path.read_text(encoding="utf-8"))
    record = StopRecoveryJournal.canonical_bytes(envelope["record"])
    digest = json.dumps(envelope["record_sha256"], separators=(",", ":")).encode("ascii")
    raw = (
        b'{"record":' + record
        + b',"record":' + record
        + b',"record_sha256":' + digest + b'}'
    )
    path.write_bytes(raw)
    with pytest.raises(JournalIntegrityError, match="malformed or tampered"):
        j.verify()


def test_wal_rejects_noncanonical_envelope_whitespace(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    path = tmp_path / (j.run_id + ".stop-wal.00000001.json")
    envelope = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps(envelope, sort_keys=True, indent=2), encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="malformed or tampered"):
        j.verify()
