from __future__ import annotations

import re
from pathlib import Path

from ci.aeda_dynamicuser_cell_probe import _inner_bwrap_python
from sandbox.seccomp_policy import (
    REQUIRED_BASE_DENY_SYSCALLS,
    REQUIRED_WORKER_DENY_SYSCALLS,
)


ROOT = Path(__file__).resolve().parents[1]


def test_io_uring_and_kernel_attack_surface_are_mandatory_seccomp_rules():
    expected = {
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "open_tree",
        "move_mount",
        "fsopen",
        "fsconfig",
        "fsmount",
        "mount_setattr",
        "fspick",
        "bpf",
        "open_by_handle_at",
        "name_to_handle_at",
        "userfaultfd",
        "kexec_load",
        "kexec_file_load",
        "pidfd_getfd",
        "process_vm_readv",
        "process_vm_writev",
    }
    assert expected <= REQUIRED_BASE_DENY_SYSCALLS
    assert expected <= REQUIRED_WORKER_DENY_SYSCALLS


def test_worker_bootstrap_declares_in_process_trust_boundary_and_fd_hygiene():
    source = (ROOT / "sandbox" / "worker_bootstrap.py").read_text(encoding="utf-8")
    assert "def _close_inherited_fds(*, keep_fds: tuple[int, ...] = ())" in source
    assert 'os.listdir("/proc/self/fd")' in source
    assert "os.close(fd)" in source
    assert "this interpreter's address space" in source
    assert "_ensure_worker_profile_stacked()" in source
    assert "aa_stack_onexec" in source
    assert "_close_inherited_fds(keep_fds=(input_fd,))" in source
    assert "_create_sealed_input_fd(input_bytes)" in source
    assert "F_SEAL_WRITE" in source and "F_SEAL_SHRINK" in source
    assert "F_SEAL_GROW" in source and "F_SEAL_SEAL" in source
    assert "FRONTIER_INPUT_PATH" not in source
    assert "payload_dir = Path(tempfile.mkdtemp" not in source
    main = source[source.index("def main()"):]
    assert main.index("_ensure_worker_profile_stacked()") < main.index("_install_worker_filter_from_fd(")
    assert source.index("_close_inherited_fds(keep_fds=(input_fd,))") < source.index(
        "exec(payload_code, payload_namespace, payload_namespace)"
    )


def test_apparmor_worker_layer_is_stacked_and_path_limited():
    workflow = (
        ROOT / ".github" / "workflows" / "frontier-linux-lifecycle.yml"
    ).read_text(encoding="utf-8")
    policy = (
        ROOT / "policy" / "frontier-ci-userns.apparmor"
    ).read_text(encoding="utf-8")
    assert "policy/frontier-ci-userns.apparmor" in workflow
    assert "apparmor_parser -Q -W" in workflow
    assert "/sys/kernel/security/apparmor/features/domain/stack" in workflow
    assert "profile frontier-ci-bwrap /usr/bin/bwrap flags=(attach_disconnected.path=/proc,mediate_deleted)" in policy
    assert "owner /proc/proc/[0-9]*/uid_map rw," in policy
    assert "owner /proc/proc/[0-9]*/gid_map rw," in policy
    assert "owner /proc/proc/[0-9]*/setgroups rw," in policy
    assert "owner /proc/proc/[0-9]*/mounts r," in policy
    assert "owner /proc/proc/[0-9]*/mountinfo r," in policy
    assert "owner /proc/proc/[0-9]*/status r," in policy
    assert "owner /proc/proc/[0-9]*/attr/current r," in policy
    assert "owner /proc/proc/[0-9]*/fd/ r," in policy
    assert "/usr/bin/python3 ix," in policy
    assert "/usr/bin/python3.12 ix," in policy
    assert "change_profile /usr/bin/python3 -> &frontier-ci-bwrap-worker," in policy
    assert "change_profile /usr/bin/python3.12 -> &frontier-ci-bwrap-worker," in policy
    assert "pix -> &frontier-ci-bwrap-worker" not in policy
    assert not re.search(r"\baudit\b", policy, re.IGNORECASE)

    worker = policy.split("profile frontier-ci-bwrap-worker", 1)[1].split(
        "{", 1
    )[1].split("}", 1)[0]
    assert "capability sys_admin," not in worker
    assert "deny network," in worker
    assert "deny userns," in worker
    assert "profile frontier-ci-bwrap-worker flags=(attach_disconnected.path=/dev,mediate_deleted)" in policy
    assert "/dev/dev/null rw," in worker
    assert 'signal (receive, send) set=("exists", "kill") peer=frontier-ci-bwrap,' in policy
    assert "deny mount," in worker
    assert "deny ptrace," in worker
    # Production payload files are never mounted from the host workspace.
    # They arrive only through the supervisor-controlled payload pipe and are
    # materialized inside the worker's private /tmp tmpfs after admission.
    assert "/workspace/worker.py r," not in worker
    assert "/workspace/input.json r," not in worker
    assert "/tmp/** rwk," in worker
    assert "owner /proc/[0-9]*/fd/ r," in worker
    assert "/proc/** r" not in worker
    assert "/workspace/** r," not in worker


def test_aeda_apparmor_negative_controls_match_compiled_probe_and_behavioral_contract():
    source = (
        ROOT / "ci" / "aeda_dynamicuser_cell_probe.py"
    ).read_text(encoding="utf-8")
    probe = _inner_bwrap_python()
    assert '"unix_socket_denied": _socket_denied()' in probe
    assert '"workspace_canary_denied": _workspace_canary_denied()' in probe
    assert '"userns_denied": _userns_denied()' in probe
    assert 'os.readlink("/proc/self/ns/user")' in probe
    assert 'os.stat("/proc/self/ns/user")' not in probe
    assert 'open("/workspace/deny-canary.txt", "rb")' in probe
    assert "CLONE_NEWUSER" in probe
    assert 'family="unix"' in source
    assert 'name="/workspace/deny-canary.txt"' in source
    assert 'inner.get("unix_socket_denied") is True' in source
    assert 'inner.get("workspace_canary_denied") is True' in source
    assert 'worker_userns_ok = inner.get("userns_denied") is True' in source
    assert 'cgroup_read_error.get("errno") == errno.EACCES' in source
    assert 'Explicit "deny userns" rules are not guaranteed to emit audit records.' in source


def test_apparmor_setup_can_stage_only_worker_filter_and_bootstrap_files():
    policy = (ROOT / "policy" / "frontier-ci-userns.apparmor").read_text(
        encoding="utf-8"
    )
    setup = policy.split("profile frontier-ci-bwrap ", 1)[1].split(
        "profile frontier-ci-bwrap-worker", 1
    )[0]
    worker = policy.split("profile frontier-ci-bwrap-worker", 1)[1]
    assert "/run/frontier/ r," in setup
    assert "/run/frontier/worker-seccomp.bpf r," in setup
    assert "/run/frontier/worker_bootstrap.py r," in setup
    assert "/run/frontier/** rw" not in setup
    assert "/bindfile* rw," in setup
    assert "/bindfile**" not in setup
    assert "/bindfile* rw," not in worker
    assert "/run/frontier/worker-seccomp.bpf r," in worker
    assert "/run/frontier/worker_bootstrap.py r," in worker
    assert "/run/frontier/worker-seccomp.bpf rw," not in worker
    assert "/run/frontier/worker_bootstrap.py rw," not in worker



def test_lifecycle_bootstrap_stacks_worker_profile_before_installing_canary_lockdown():
    source = (ROOT / "sandbox" / "lifecycle_bootstrap.py").read_text(encoding="utf-8")
    main = source[source.index("def main()"):]
    assert "aa_stack_onexec" in source
    assert main.index("_ensure_worker_profile_stacked()") < main.index("install_lifecycle_canary_lockdown()")
