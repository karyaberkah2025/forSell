from __future__ import annotations

from copy import deepcopy

import pytest

from sandbox.policy_manifest import (
    PolicyManifestError,
    build_policy_digest,
    canonical_policy_manifest_bytes,
)


def manifest():
    return {
        "schema_version": 1,
        "bwrap_binary_sha256": "a" * 64,
        "bwrap_argv": [
            "/usr/bin/bwrap",
            "--unshare-user",
            "--uid", "65534",
            "--gid", "65534",
            "--seccomp", "<BWRAP_BPF_FD>",
            "--ro-bind-data", "<WORKER_BPF_FD>", "/run/frontier/worker-seccomp.bpf",
        ],
        "helper_argv": [
            "/usr/bin/python3", "-I", "-S", "-B",
            "/proc/self/fd/<HELPER_FD>", "<RUN_CGROUP_PATH>",
            "--exec-fd", "<BWRAP_FD>",
        ],
        "worker_interpreter_argv": [
            "/usr/bin/python3", "-I", "-S", "-B",
            "/run/frontier/worker_bootstrap.py",
            "/workspace/worker.py",
            "d" * 64,
            "1234",
            "c" * 64,
            "256",
        ],
        "mount_layout": [
            ["/usr", "/usr", "ro"],
            ["/workspace", "/workspace", "ro"],
            ["/run/frontier/worker-seccomp.bpf", "ro", "0444"],
        ],
        "namespace_flags": ["--unshare-user", "--unshare-pid", "--unshare-net"],
        "uid": 65534,
        "gid": 65534,
        "seccomp_bwrap_sha256": "b" * 64,
        "seccomp_worker_sha256": "c" * 64,
        "worker_payload_frame_sha256": "d" * 64,
        "worker_payload_frame_size": 1234,
        "seccomp_filter_mode": "SECCOMP_MODE_FILTER",
        "seccomp_layers": ["bubblewrap-base", "worker-lockdown"],
        "no_new_privs": True,
        "cgroup_controllers": {
            "memory.max": 268435456,
            "pids.max": 16,
            "cpu.max": {"quota_us": 100000, "period_us": 100000},
            "memory.oom.group": True,
        },
        "rlimits": {
            "RLIMIT_CPU": {"soft": 10, "hard": 11},
            "RLIMIT_AS": {"soft": 268435456, "hard": 268435456},
            "RLIMIT_FSIZE": {"soft": 8388608, "hard": 8388608},
            "RLIMIT_CORE": {"soft": 0, "hard": 0},
            "RLIMIT_NOFILE": {"soft": 64, "hard": 64},
        },
        "rlimits_inherited": {
            "RLIMIT_MEMLOCK": {"soft": 65536, "hard": 65536},
            "RLIMIT_MSGQUEUE": {"soft": 819200, "hard": 819200},
            "RLIMIT_NPROC": {"soft": 1024, "hard": 1024},
            "RLIMIT_SIGPENDING": {"soft": 1024, "hard": 1024},
        },
        "runtime_limits": {
            "wall_time_seconds": 15.0,
            "output_max_bytes_per_stream": 2097152,
            "tmpfs_max_bytes": 16777216,
        },
        "enforcement_status": {
            "cgroup_controller_readback": "VERIFIED_AT_CREATE",
            "rlimit_readback": "VERIFIED_BEFORE_EXEC",
            "no_new_privs_and_seccomp": "INSTALL_REQUIRED_BEFORE_PAYLOAD",
            "apparmor": "REQUIRED_AND_CHECKED_AT_ADMISSION",
            "cgroup_bpf": "UNVERIFIED",
        },
        "apparmor_profile": "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)",
        "payload_gate": "SUPERVISOR_RELEASES_AFTER_LIVE_KERNEL_EVIDENCE",
        "cgroup_bpf_policy_sha256": "UNVERIFIED",
        "helper_sha256": "d" * 64,
        "worker_bootstrap_sha256": "e" * 64,
        "interpreter_sha256": "f" * 64,
    }


def test_policy_digest_is_canonical_across_mapping_insertion_order():
    first = manifest()
    second = dict(reversed(list(first.items())))
    assert canonical_policy_manifest_bytes(first) == canonical_policy_manifest_bytes(second)
    assert build_policy_digest(first) == build_policy_digest(second)


def test_policy_digest_changes_when_rlimit_nofile_changes():
    baseline = manifest()
    mutated = deepcopy(baseline)
    mutated["rlimits"]["RLIMIT_NOFILE"] = {"soft": 32, "hard": 32}
    assert build_policy_digest(mutated) != build_policy_digest(baseline)


def test_policy_digest_changes_when_only_mount_or_bwrap_argv_changes():
    baseline = manifest()
    changed = deepcopy(baseline)
    changed["mount_layout"][1][2] = "rw"
    assert build_policy_digest(changed) != build_policy_digest(baseline)

    changed = deepcopy(baseline)
    changed["bwrap_argv"][1] = "--share-user"
    assert build_policy_digest(changed) != build_policy_digest(baseline)




def test_policy_digest_changes_when_inherited_hard_limit_changes():
    baseline = manifest()
    changed = deepcopy(baseline)
    changed["rlimits_inherited"]["RLIMIT_MEMLOCK"]["hard"] = 0
    assert build_policy_digest(changed) != build_policy_digest(baseline)


def test_policy_digest_changes_when_only_no_new_privs_or_seccomp_mode_changes():
    baseline = manifest()
    changed = deepcopy(baseline)
    changed["no_new_privs"] = False
    assert build_policy_digest(changed) != build_policy_digest(baseline)

    changed = deepcopy(baseline)
    changed["seccomp_filter_mode"] = "SECCOMP_MODE_DISABLED"
    assert build_policy_digest(changed) != build_policy_digest(baseline)


def test_policy_digest_changes_when_only_runtime_timeout_or_output_limit_changes():
    baseline = manifest()
    changed = deepcopy(baseline)
    changed["runtime_limits"]["wall_time_seconds"] = 30.0
    assert build_policy_digest(changed) != build_policy_digest(baseline)

    changed = deepcopy(baseline)
    changed["runtime_limits"]["output_max_bytes_per_stream"] = 4096
    assert build_policy_digest(changed) != build_policy_digest(baseline)


def test_policy_manifest_rejects_missing_effective_policy_fields():
    incomplete = manifest()
    del incomplete["apparmor_profile"]
    with pytest.raises(PolicyManifestError, match="missing required fields"):
        build_policy_digest(incomplete)


def test_policy_manifest_rejects_floats_and_non_json_values():
    invalid = manifest()
    invalid["runtime_limits"]["wall_time_seconds"] = float("nan")
    with pytest.raises(PolicyManifestError, match="non-finite float"):
        build_policy_digest(invalid)
