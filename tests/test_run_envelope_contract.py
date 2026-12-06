from __future__ import annotations

from dataclasses import replace

import os
import pytest

from sandbox.run_envelope import (
    CgroupDirectoryPin,
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
    evaluate_run_envelope,
    finalize_run_envelope,
)


def identity() -> RunEnvelopeIdentity:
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


def test_run_envelope_identity_rejects_all_zero_invocation_id():
    item = identity()
    invalid = replace(item, invocation_id="0" * 32)
    with pytest.raises(ValueError, match="invocation_id"):
        invalid.validate()


def observation(item: RunEnvelopeIdentity) -> RunEnvelopeObservation:
    return RunEnvelopeObservation(
        unit_name=item.unit_name,
        invocation_id=item.invocation_id,
        control_group=item.control_group,
        cgroup_dev=item.cgroup_dev,
        cgroup_ino=item.cgroup_ino,
        cgroup_type="domain",
        delegated_parent=item.delegated_parent,
        parent_dev=item.parent_dev,
        parent_ino=item.parent_ino,
        policy_digest=item.policy_digest,
        enrollment_record_digest=item.enrollment_record_digest,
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
        invocation_id_current=item.invocation_id,
        restart_policy="no",
        n_restarts=0,
        unit_result="success",
        oom_kill_count=0,
        finalizer_kill_attributed=False,
        control_group_current=item.control_group,
        stop_wal_verified=True,
        stop_job_done=True,
        post_stop_properties_verified=True,
        cgroup_snapshot_verified=True,
        termination_mode="DIRECT",
    )


def test_unit_gc_without_final_oom_evidence_is_quarantined():
    item = identity()
    seen = replace(
        observation(item),
        termination_mode="VERIFIED_GC",
        unit_gc_verified=True,
        populated=None,
        oom_kill_count=None,
    )
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "QUARANTINED"
    assert verdict.code == "ERR_OOM_EVIDENCE_UNKNOWN"
    assert not verdict.verified


def test_run_envelope_requires_full_identity_and_independent_closure():
    item = identity()
    item.validate()
    verdict = evaluate_run_envelope(item, observation(item))
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert verdict.reasons == (
        "authenticated external TCB enrollment/observation MAC is absent",
    )
    assert not verdict.verified


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("invocation_id", "d" * 32),
        ("control_group", "/system.slice/replaced.service"),
        ("cgroup_ino", 999),
        ("cgroup_type", "threaded"),
        ("parent_ino", 999),
        ("policy_digest", "d" * 64),
        ("enrollment_record_digest", "d" * 64),
        ("cgroup_dirfd_pinned", False),
        ("enrollment_record_verified", False),
        ("tcb_authority_present", False),
        ("active_state", "active"),
        ("sub_state", "running"),
        ("populated", True),
        ("process_enumeration_complete", False),
        ("process_set_empty", False),
        ("resource_policy_verified", False),
        ("confinement_policy_preserved", False),
        ("observer_authoritative", False),
        ("subtree_kill_requested", False),
        ("cgroup_snapshot_verified", False),
        ("stop_wal_verified", False),
        ("stop_job_done", False),
        ("post_stop_properties_verified", False),
        ("control_group_current", "/system.slice/replaced.service"),
        ("termination_mode", ""),
        ("unit_result", "signal"),
        ("unit_result", "oom-kill"),
        ("oom_kill_count", 1),
        ("oom_kill_count", None),
        ("finalizer_kill_attributed", True),
        ("cgroup_root_identity_verified", False),
        ("subtree_removal_evidence_verified", False),
    ],
)
def test_any_identity_or_evidence_gap_is_incomplete(field, value):
    item = identity()
    seen = replace(observation(item), **{field: value})
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "INCOMPLETE"
    assert not verdict.verified


def test_identity_rejects_non_child_cgroup_and_wrong_unit():
    item = identity()
    with pytest.raises(ValueError, match="direct child"):
        replace(item, control_group="/system.slice/team/run").validate()
    with pytest.raises(ValueError, match="unit name"):
        replace(item, unit_name="frontier-other.service").validate()
    with pytest.raises(ValueError, match="direct child"):
        replace(
            item,
            control_group="/system.slice/frontier-different.service",
        ).validate()
    with pytest.raises(ValueError, match="positive exact integer"):
        replace(item, cgroup_ino=0).validate()



def test_enrollment_record_digest_rejects_invocation_substitution():
    item = identity()
    replaced_identity = replace(item, invocation_id="d" * 32)
    with pytest.raises(ValueError, match="enrollment record digest"):
        replaced_identity.validate()


def test_finalizer_without_external_tcb_authority_never_verifies():
    item = identity()

    class UntrustedController:
        def stop_exact_invocation(self, received, timeout_seconds):
            raise AssertionError("must not call an unauthoritative controller")

        def observe_after_stop(self, received):
            raise AssertionError("must not observe through an unauthoritative controller")

    verdict = finalize_run_envelope(UntrustedController(), item)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_AUTHORITY_ABSENT"


def test_cgroup_directory_pin_prevents_path_substitution_and_inode_reuse(tmp_path):
    original = tmp_path / "frontier-run-pin"
    original.mkdir()
    (original / "sentinel").write_text("original", encoding="ascii")
    pin = CgroupDirectoryPin.open(original)
    try:
        original_stat = os.fstat(pin.fd)
        assert pin.matches_current_path()
        moved = tmp_path / "frontier-run-pin-old"
        original.rename(moved)
        original.mkdir()
        (original / "sentinel").write_text("replacement", encoding="ascii")
        assert not pin.matches_current_path()
        pinned_stat = os.fstat(pin.fd)
        assert (pinned_stat.st_dev, pinned_stat.st_ino) == (
            original_stat.st_dev, original_stat.st_ino
        )
        child_fd = pin.open_child("sentinel", os.O_RDONLY)
        try:
            assert os.read(child_fd, 32) == b"original"
        finally:
            os.close(child_fd)
    finally:
        pin.close()


def test_open_directory_fd_prevents_inode_reuse_after_rmdir_and_recreate(tmp_path):
    original = tmp_path / "frontier-run-reuse"
    original.mkdir()
    pin = CgroupDirectoryPin.open(original)
    try:
        pinned = os.fstat(pin.fd)
        original.rmdir()
        original.mkdir()
        replacement = os.stat(original, follow_symlinks=False)
        still_pinned = os.fstat(pin.fd)
        assert (still_pinned.st_dev, still_pinned.st_ino) == (
            pinned.st_dev, pinned.st_ino
        )
        assert (replacement.st_dev, replacement.st_ino) != (
            pinned.st_dev, pinned.st_ino
        )
        assert not pin.matches_current_path()
    finally:
        pin.close()


def test_cgroup_directory_pin_rejects_symlink_and_parent_components(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        CgroupDirectoryPin.open(link)


def test_finalizer_stops_exact_invocation_before_observing():
    item = identity()
    calls = []

    class Controller:
        tcb_authority_present = True

        def stop_exact_invocation(self, received, timeout_seconds):
            assert received == item
            assert timeout_seconds == 4.0
            calls.append("stop")

        def observe_after_stop(self, received):
            assert received == item
            calls.append("observe")
            return observation(item)

    verdict = finalize_run_envelope(Controller(), item, timeout_seconds=4)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert calls == ["stop", "observe"]



def test_boolean_tcb_claims_and_plain_record_digest_cannot_issue_verified():
    item = identity()
    seen = observation(item)
    assert seen.tcb_authority_present is True
    assert seen.enrollment_record_verified is True
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert not verdict.verified


def test_finalizer_fails_closed_on_controller_stop_failure():
    item = identity()

    class Controller:
        tcb_authority_present = True

        def stop_exact_invocation(self, received, timeout_seconds):
            raise TimeoutError("systemd stop timeout")

        def observe_after_stop(self, received):
            raise AssertionError("observation must not run after failed stop")

    verdict = finalize_run_envelope(Controller(), item)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_STOP_OR_OBSERVATION_FAILED"



def test_blank_invocation_id_requires_complete_anchored_stop_proof():
    item = identity()
    baseline = replace(observation(item), invocation_id_current="")
    assert baseline.invocation_id_current == ""
    verdict = evaluate_run_envelope(item, baseline)
    assert "invocation_id_current_matches" not in verdict.reasons

    unanchored = replace(baseline, stop_wal_verified=False)
    verdict = evaluate_run_envelope(item, unanchored)
    assert verdict.status == "INCOMPLETE"
    assert not verdict.verified
    assert "stop_wal_verified" in verdict.reasons


def test_direct_empty_does_not_require_systemd_unit_gc():
    item = identity()
    baseline = observation(item)
    direct = replace(
        baseline,
        cgroup_root_removed=False,
        unit_gc_verified=False,
        termination_mode="DIRECT",
        populated=False,
        cgroup_snapshot_verified=True,
    )
    verdict = evaluate_run_envelope(item, direct)
    assert "cgroup_cleanup_proven" not in verdict.reasons
    assert "unit_gc_verified_or_direct_empty" not in verdict.reasons


def test_cgroup_directory_pin_close_error_cannot_double_close_reused_fd(
    tmp_path, monkeypatch
):
    import sandbox.run_envelope as run_envelope

    target = tmp_path / "cgroup"
    target.mkdir()
    pin = CgroupDirectoryPin.open(target)
    released_fd = pin.fd
    real_close = os.close
    raised = False

    def close_then_report_error(fd):
        nonlocal raised
        real_close(fd)
        if fd == released_fd and not raised:
            raised = True
            raise OSError("simulated late close error")

    monkeypatch.setattr(run_envelope.os, "close", close_then_report_error)
    with pytest.raises(OSError, match="late close error"):
        pin.close()

    assert pin._closed is True
    assert pin.fd == -1
    replacement_fd = os.open("/dev/null", os.O_RDONLY)
    try:
        # Repeated close is a no-op and must not close the newly reused number.
        assert replacement_fd == released_fd
        pin.close()
        os.fstat(replacement_fd)
    finally:
        real_close(replacement_fd)
