from __future__ import annotations

import json
import os
from dataclasses import replace

import pytest

from sandbox.run_envelope import (
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
    evaluate_run_envelope,
)
from sandbox.tcb_attestation import (
    TcbEnrollmentStore,
    create_enrollment_mac,
    create_observation_mac,
    read_tcb_key_fd,
    verify_enrollment_mac,
    verify_observation_mac,
)


KEY = b"frontier-test-tcb-key-material-32-bytes-minimum"
KEY_ID = "test-key-v1"


def make_identity() -> RunEnvelopeIdentity:
    run_id = "run-" + "a" * 24
    provisional = RunEnvelopeIdentity(
        run_id=run_id,
        unit_name=f"frontier-run@{run_id}.service",
        invocation_id="b" * 32,
        control_group=f"/system.slice/frontier-run@{run_id}.service",
        cgroup_dev=11,
        cgroup_ino=22,
        delegated_parent="/system.slice",
        parent_dev=11,
        parent_ino=3,
        cgroup_type="domain",
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        backend_pid=12345,
        backend_uid=1001,
        backend_gid=1001,
        backend_start_time="123",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        enrollment_record_digest="0" * 64,
    )
    return replace(
        provisional,
        enrollment_record_digest=build_enrollment_record_digest(provisional),
    )


def make_observation(identity: RunEnvelopeIdentity) -> RunEnvelopeObservation:
    return RunEnvelopeObservation(
        unit_name=identity.unit_name,
        invocation_id=identity.invocation_id,
        control_group=identity.control_group,
        cgroup_dev=identity.cgroup_dev,
        cgroup_ino=identity.cgroup_ino,
        cgroup_type="domain",
        delegated_parent=identity.delegated_parent,
        parent_dev=identity.parent_dev,
        parent_ino=identity.parent_ino,
        policy_digest=identity.policy_digest,
        enrollment_record_digest=identity.enrollment_record_digest,
        cgroup_dirfd_pinned=True,
        enrollment_record_verified=True,
        tcb_authority_present=True,
        active_state="inactive",
        sub_state="dead",
        populated=False,
        process_enumeration_complete=True,
        process_set_empty=True,
        resource_policy_verified=True,
        confinement_policy_preserved=True,
        observer_authoritative=True,
        subtree_kill_requested=True,
        cgroup_root_removed=True,
        cgroup_root_identity_verified=True,
        subtree_removal_evidence_verified=True,
        dac_containment_verified=True,
        invocation_id_current=identity.invocation_id,
        restart_policy="no",
        n_restarts=0,
        unit_result="success",
        oom_kill_count=0,
        finalizer_kill_attributed=False,
        control_group_current=identity.control_group,
        stop_wal_verified=True,
        stop_job_done=True,
        post_stop_properties_verified=True,
        cgroup_snapshot_verified=True,
        termination_mode="DIRECT",
    )


def test_enrollment_mac_binds_identity_and_key_id():
    identity = make_identity()
    mac = create_enrollment_mac(identity, key=KEY, key_id=KEY_ID)
    assert verify_enrollment_mac(identity, mac, key=KEY, expected_key_id=KEY_ID)
    assert not verify_enrollment_mac(
        replace(identity, invocation_id="d" * 32),
        mac,
        key=KEY,
        expected_key_id=KEY_ID,
    )
    assert not verify_enrollment_mac(
        replace(identity, payload_digest="e" * 64),
        mac,
        key=KEY,
        expected_key_id=KEY_ID,
    )
    assert not verify_enrollment_mac(identity, mac, key=KEY, expected_key_id="rotated-key")
    with pytest.raises(ValueError, match="at least 32 bytes"):
        create_enrollment_mac(identity, key=b"short", key_id=KEY_ID)


def test_observation_mac_binds_whole_subtree_and_stop_evidence():
    identity = make_identity()
    observed = make_observation(identity)
    mac = create_observation_mac(identity, observed, key=KEY, key_id=KEY_ID)
    assert verify_observation_mac(
        identity, observed, mac, key=KEY, expected_key_id=KEY_ID
    )
    changed = replace(observed, cgroup_root_removed=False)
    assert not verify_observation_mac(
        identity, changed, mac, key=KEY, expected_key_id=KEY_ID
    )


def test_tcb_enrollment_store_is_append_only_and_authenticates_record(tmp_path):
    directory = tmp_path / "enrollments"
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    identity = make_identity()
    with TcbEnrollmentStore.open(str(directory), expected_uid=os.getuid()) as store:
        store.write(identity, key=KEY, key_id=KEY_ID)
        loaded = store.load(identity.run_id, key=KEY, expected_key_id=KEY_ID)
        assert loaded == identity
        with pytest.raises(FileExistsError):
            store.write(identity, key=KEY, key_id=KEY_ID)

    record_path = directory / f"{identity.run_id}.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["identity"]["invocation_id"] = "d" * 32
    record_path.chmod(0o600)
    record_path.write_text(json.dumps(record), encoding="utf-8")
    record_path.chmod(0o400)
    with TcbEnrollmentStore.open(str(directory), expected_uid=os.getuid()) as store:
        with pytest.raises(ValueError, match="authentication failed"):
            store.load(identity.run_id, key=KEY, expected_key_id=KEY_ID)


def test_tcb_store_rejects_group_or_other_access(tmp_path):
    directory = tmp_path / "open-store"
    directory.mkdir(mode=0o755)
    os.chmod(directory, 0o755)
    with pytest.raises(ValueError, match="group/other"):
        TcbEnrollmentStore.open(str(directory), expected_uid=os.getuid())


def test_tcb_key_fd_requires_owner_only_read_only_regular_file(tmp_path):
    key_path = tmp_path / "tcb.key"
    key_path.write_bytes(KEY)
    key_path.chmod(0o400)
    fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        assert read_tcb_key_fd(fd, expected_uid=os.getuid()) == KEY
    finally:
        os.close(fd)

    key_path.chmod(0o444)
    fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with pytest.raises(ValueError, match="group/other"):
            read_tcb_key_fd(fd, expected_uid=os.getuid())
    finally:
        os.close(fd)


def test_tcb_key_fd_does_not_change_shared_file_offset(tmp_path):
    key_path = tmp_path / "tcb-offset.key"
    key_path.write_bytes(KEY)
    key_path.chmod(0o400)
    fd = os.open(key_path, os.O_RDONLY)
    try:
        os.lseek(fd, 7, os.SEEK_SET)
        assert read_tcb_key_fd(fd, expected_uid=os.getuid()) == KEY
        assert os.lseek(fd, 0, os.SEEK_CUR) == 7
    finally:
        os.close(fd)

def test_evaluator_requires_both_authenticated_enrollment_and_observation():
    identity = make_identity()
    observed = make_observation(identity)
    enrollment_mac = create_enrollment_mac(identity, key=KEY, key_id=KEY_ID)
    observation_mac = create_observation_mac(
        identity, observed, key=KEY, key_id=KEY_ID
    )
    verdict = evaluate_run_envelope(
        identity,
        observed,
        enrollment_attestation=enrollment_mac,
        observation_attestation=observation_mac,
        attestation_key=KEY,
        expected_key_id=KEY_ID,
    )
    assert verdict.status == "PROTOTYPE_ONLY"
    assert verdict.code == "ERR_TCB_HMAC_PROTOTYPE_ONLY"

    forged = replace(observed, cgroup_root_removed=False)
    rejected = evaluate_run_envelope(
        identity,
        forged,
        enrollment_attestation=enrollment_mac,
        observation_attestation=observation_mac,
        attestation_key=KEY,
        expected_key_id=KEY_ID,
    )
    assert rejected.status == "INCOMPLETE"
    assert rejected.code == "ERR_TCB_ATTESTATION_INVALID"


def test_evaluator_rejects_invalid_tcb_observation_mac():
    identity = make_identity()
    observed = make_observation(identity)
    enrollment_mac = create_enrollment_mac(identity, key=KEY, key_id=KEY_ID)
    observation_mac = create_observation_mac(
        identity, observed, key=KEY, key_id=KEY_ID
    )
    wrong_key = b"wrong-key-material-that-is-at-least-32-bytes"
    verdict = evaluate_run_envelope(
        identity,
        observed,
        enrollment_attestation=enrollment_mac,
        observation_attestation=observation_mac,
        attestation_key=wrong_key,
        expected_key_id=KEY_ID,
    )
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTATION_INVALID"

