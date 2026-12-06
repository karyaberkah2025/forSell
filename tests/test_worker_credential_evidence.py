from __future__ import annotations

import pytest

from sandbox.execution_backend import LinuxOSEvidenceCollector


def _status(**overrides):
    value = {
        "Groups": "",
        "CapInh": "0000000000000000",
        "CapPrm": "0000000000000000",
        "CapEff": "0000000000000000",
        "CapBnd": "0000000000000000",
        "CapAmb": "0000000000000000",
    }
    value.update(overrides)
    return value


def test_worker_credential_boundary_accepts_empty_groups_and_zero_capability_sets():
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status())

    assert evidence["supplementary_groups_valid"] is True
    assert evidence["supplementary_groups"] == []
    assert evidence["no_supplementary_groups"] is True
    assert evidence["capability_sets_valid"] is True
    assert evidence["all_capabilities_dropped"] is True


@pytest.mark.parametrize("groups", ["1001", "1001 27", "0"])
def test_worker_credential_boundary_rejects_inherited_supplementary_groups(groups):
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status(Groups=groups))

    assert evidence["supplementary_groups_valid"] is True
    assert evidence["supplementary_groups"] != []
    assert evidence["no_supplementary_groups"] is False


@pytest.mark.parametrize("groups", [None, "root", "10 nope"])
def test_worker_credential_boundary_rejects_missing_or_malformed_group_evidence(groups):
    status = _status()
    if groups is None:
        status.pop("Groups")
    else:
        status["Groups"] = groups

    evidence = LinuxOSEvidenceCollector._credential_boundary(status)

    assert evidence["supplementary_groups_valid"] is False
    assert evidence["no_supplementary_groups"] is False
    assert evidence["supplementary_groups"] is None


@pytest.mark.parametrize("field", LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS)
def test_worker_credential_boundary_requires_every_capability_set_to_be_zero(field):
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status(**{field: "1"}))

    assert evidence["capability_sets_valid"] is True
    assert evidence["capability_sets"][field] == 1
    assert evidence["all_capabilities_dropped"] is False


@pytest.mark.parametrize("field", LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS)
def test_worker_credential_boundary_rejects_missing_or_malformed_capability_evidence(field):
    for value in (None, "not-hex", ""):
        status = _status()
        if value is None:
            status.pop(field)
        else:
            status[field] = value

        evidence = LinuxOSEvidenceCollector._credential_boundary(status)

        assert evidence["capability_sets_valid"] is False
        assert evidence["capability_sets"][field] is None
        assert evidence["all_capabilities_dropped"] is False



def _complete_evidence():
    from sandbox.execution_backend import _WORKER_EVIDENCE_CHECKS

    return {
        "collection_status": "OBSERVATIONS_COMPLETE",
        "checks": {name: True for name in _WORKER_EVIDENCE_CHECKS},
        "supplementary_groups": [],
        "capability_sets": {
            name: 0 for name in LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS
        },
        "worker_process_identity": {
            "status_pid": 300,
            "status_procfs_pid": 4000,
            "status_nspid": [4000, 300, 1],
            "status_pid_role": "pid_namespace_init",
            "caller_pid_namespace_index": 1,
            "pid": 301,
            "procfs_pid": 4321,
            "parent_procfs_pid": 4000,
            "start_time": "12345",
            "nspid": [4321, 301, 2],
            "cgroup_path": "/frontier/run-1",
            "pid_namespace_dev": 5,
            "pid_namespace_ino": 4026532254,
            "init_start_time": "11111",
            "identity_source": "bwrap_status+pidfd_fdinfo_nspid+procfs_process_tree+cgroup.procs",
            "identity_verified": True,
        },
    }


def test_complete_worker_evidence_is_required_for_authenticated_isolation():
    from sandbox.execution_backend import _derive_isolation_status

    assert _derive_isolation_status(
        tcb_active=True,
        tcb_verdict_status="VERIFIED",
        tcb_verdict_code="RUN_ENVELOPE_CLOSED",
        evidence=_complete_evidence(),
    ) == "VERIFIED"


@pytest.mark.parametrize(
    "evidence",
    [
        None,
        {"collection_status": "COLLECTION_FAILED"},
        {
            **_complete_evidence(),
            "collection_status": "OBSERVATIONS_INCOMPLETE",
        },
        {
            **_complete_evidence(),
            "supplementary_groups": [27],
        },
        {
            **_complete_evidence(),
            "capability_sets": {
                **_complete_evidence()["capability_sets"],
                "CapBnd": 1,
            },
        },
    ],
)
def test_tcb_verified_cannot_override_incomplete_worker_evidence(evidence):
    from sandbox.execution_backend import _derive_isolation_status

    assert _derive_isolation_status(
        tcb_active=True,
        tcb_verdict_status="VERIFIED",
        tcb_verdict_code="RUN_ENVELOPE_CLOSED",
        evidence=evidence,
    ) == "TCB_INCOMPLETE:OS_EVIDENCE_INCOMPLETE"


def test_worker_os_evidence_requires_verified_pidfd_process_identity():
    from sandbox.execution_backend import _worker_os_evidence_complete

    evidence = _complete_evidence()
    evidence.pop("worker_process_identity")
    assert _worker_os_evidence_complete(evidence) is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda identity: identity.update(identity_verified=False),
        lambda identity: identity.update(pid=999),
        lambda identity: identity.update(status_pid=999),
        lambda identity: identity.update(procfs_pid=999),
        lambda identity: identity.update(cgroup_path="/frontier/../other"),
        lambda identity: identity.update(status_pid_role="unknown"),
    ],
)
def test_worker_os_evidence_rejects_inconsistent_process_identity(mutate):
    from sandbox.execution_backend import _worker_os_evidence_complete

    evidence = _complete_evidence()
    mutate(evidence["worker_process_identity"])
    assert _worker_os_evidence_complete(evidence) is False


def test_non_tcb_run_is_never_authenticated_by_os_evidence_alone():
    from sandbox.execution_backend import _derive_isolation_status

    assert _derive_isolation_status(
        tcb_active=False,
        tcb_verdict_status=None,
        tcb_verdict_code=None,
        evidence=_complete_evidence(),
    ) == "OBSERVATIONS_COMPLETE_UNAUTHENTICATED"


def test_incomplete_evidence_never_gets_observations_complete_label():
    from sandbox.execution_backend import _derive_isolation_status

    evidence = _complete_evidence()
    evidence["checks"]["no_supplementary_groups"] = False

    assert _derive_isolation_status(
        tcb_active=False,
        tcb_verdict_status=None,
        tcb_verdict_code=None,
        evidence=evidence,
    ) == "NOT_ATTESTED"
